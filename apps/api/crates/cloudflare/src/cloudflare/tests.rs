//! Unit tests for the Cloudflare client, all 10 Wave-1 rules, offline replay, plan gating,
//! permission classification, rate-limit backoff, pagination gaps, and secret hygiene.
//! No test calls Cloudflare.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use chrono::{Duration, NaiveDate, Utc};
use open_compliance_google_workspace::portable::digest;
use serde_json::{Value, json};

use super::{
    Config, Failure,
    client::{Cloudflare, Token, ratelimit_reset, retry_after},
    observe,
    rules::{
        self, ACCOUNT_2FA_ENFORCED, ACCOUNT_SETTINGS_READ, ACCOUNT_WAF_READ, ADMINS_2FA,
        ALL_MEMBERS_2FA, ALWAYS_USE_HTTPS, AUDIT_LOGS_ACTIVE, CATALOG,
        CLOUDFLARE_MANAGED_RULESET_ID, CLOUDFLARE_OWASP_RULESET_ID,
        CLOUDFLARE_OWASP_SCORING_RULE_ID, EXCLUDED_MEMBER_EMAILS, EXEMPT_ZONES,
        GroupMembersListing, LEAVER_GRACE_DAYS, LEAVERS_REMOVED, MIN_TLS_VERSION, Outcome,
        PARAMETERS, RECEIPT_VERSION, RECEIPT_VERSION_V1, REQUIRE_EVENTS_IN_DAYS, RULES, Receipt,
        RuleSettings, SSL_MODE_FULL_STRICT, SUPER_ADMIN_COUNT, SUPER_ADMIN_COUNT_RANGE,
        SourceError, V1_RULES, WAF_MANAGED_RULES_ENABLED, WAF_MANAGED_RULES_ENABLED_V1, ZONE_READ,
        ZONE_SETTINGS_READ, ZONE_WAF_READ,
    },
    test_support::{
        ACCOUNT_ID, FakeCloudflare, GROUP_ADMINS, MEMBER_ANA, MEMBER_BEN, MEMBER_CORA, Page, TOKEN,
        ZONE_FREE_ID, ZONE_PROD_ID, audit_event_json, configured_settings, envelope, member_json,
        paged_envelope, paged_envelope_without_total_pages, setting_json, token_file,
        waf_entitlement, waf_ruleset_json, waf_ruleset_json_with_expression, zone_json,
    },
    valid_account_id,
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState, portable},
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

fn sample_roster(people: Vec<Person>, complete: bool) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: Utc::now() - Duration::hours(1),
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn person(id: &str, status: Status, end: Option<NaiveDate>, email: Option<&str>) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "ACTIVE",
            Status::Leaver => "TERMINATED",
            Status::NotStarted => "HIRED",
            Status::Other => "OTHER",
        }
        .to_owned(),
        start_date: Some(NaiveDate::from_ymd_opt(2024, 1, 10).unwrap()),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Engineer".to_owned()),
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    }
}

fn clean_roster() -> Recorded {
    let past = Utc::now().date_naive() - Duration::days(10);
    sample_roster(
        vec![
            person("p-ana", Status::Active, None, Some("ana@northwind.example")),
            person(
                "p-cleo",
                Status::Leaver,
                Some(past),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    )
}

async fn collect_with(
    fake: &FakeCloudflare,
    settings: &RuleSettings,
    roster: Option<&Recorded>,
) -> super::Collected {
    Harness::new(fake).collect(fake, settings, roster).await
}

struct Harness {
    _directory: tempfile::TempDir,
    config: std::sync::Arc<Config>,
}

impl Harness {
    fn new(fake: &FakeCloudflare) -> Self {
        let (_directory, file) = token_file();
        let config = Config::fixture(WORKSPACE, ACCOUNT_ID, fake.origin.clone(), file);
        Self { _directory, config }
    }

    async fn collect(
        &self,
        fake: &FakeCloudflare,
        settings: &RuleSettings,
        roster: Option<&Recorded>,
    ) -> super::Collected {
        if self.config.origin() == &fake.origin {
            observe(&self.config, settings, roster, super::deadline()).await
        } else {
            let config = self.config.with_origin(fake.origin.clone());
            observe(&config, settings, roster, super::deadline()).await
        }
    }
}

fn verify_all_portable(inputs: &rules::Inputs) {
    let checks = rules::results(WORKSPACE, inputs);
    assert_eq!(checks.len(), 10);
    let judged_ids: BTreeSet<&str> = rules::JUDGES.iter().map(|judge| judge.rule_id).collect();
    for check in &checks {
        let rule_id = check.collection().rule.id;
        if judged_ids.contains(rule_id) {
            assert!(
                !check.settings().is_empty(),
                "{rule_id} must record settings"
            );
        } else {
            assert!(
                check.settings().is_empty(),
                "{rule_id} is unparameterized and must not record settings"
            );
        }
        let bundle = portable::export(WORKSPACE, check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let expected_digest = digest(&bytes);
        let verified =
            portable::verify_judged(&bytes[..], &expected_digest, RULES, &rules::JUDGES).unwrap();
        assert_eq!(verified.outcome, check.outcome(), "{rule_id}");
        assert!(!String::from_utf8_lossy(&bytes).contains(TOKEN));
    }
}

#[tokio::test]
async fn passing_pro_account_passes_all_ten_checks_replays_offline_and_never_writes_or_leaks() {
    let fake = FakeCloudflare::start().await;
    let settings = configured_settings();
    let roster = clean_roster();
    let collected = collect_with(&fake, &settings, Some(&roster)).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());

    for rule in RULES {
        assert_eq!(
            collected.receipt.outcomes.get(rule.id),
            Some(&Outcome::Passed),
            "{}",
            rule.id
        );
    }

    // Strictly GET only; zero Logpush or deprecated endpoints.
    let requests = fake.requests();
    assert!(!requests.is_empty());
    for (method, path) in &requests {
        assert_eq!(method, "GET", "non-GET call to {path}");
        assert!(!path.contains("logpush"), "Logpush called: {path}");
        assert!(!path.contains("/firewall/rules"), "deprecated path: {path}");
        assert!(
            !path.contains("/firewall/waf/packages"),
            "deprecated path: {path}"
        );
        assert!(
            !path.ends_with("/settings"),
            "deprecated bulk settings path: {path}"
        );
    }

    // All 4 core permissions report granted.
    let granted = rules::granted(&collected.receipt.inputs);
    assert_eq!(
        granted,
        [
            (ACCOUNT_SETTINGS_READ, Some(true)),
            (ZONE_READ, Some(true)),
            (ZONE_SETTINGS_READ, Some(true)),
            (ZONE_WAF_READ, Some(true)),
        ]
    );

    // Offline receipt replay ignores mutated stored outcomes.
    let mut stored: Receipt =
        serde_json::from_value(serde_json::to_value(&collected.receipt).unwrap()).unwrap();
    for value in stored.outcomes.values_mut() {
        *value = Outcome::Failed;
    }
    assert_eq!(stored.replay(), Some(collected.receipt.outcomes.clone()));
    let mut unknown = stored.clone();
    unknown.receipt_version = "cloudflare-receipt@0".to_owned();
    assert_eq!(unknown.replay(), None);

    // Offline portable check export + verify_judged for all 10 rules.
    verify_all_portable(&collected.receipt.inputs);

    // Zero token leakage in receipts or debug output.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!receipt_json.contains(TOKEN));
    let token = Token::new(TOKEN).unwrap();
    assert_eq!(format!("{token:?}"), "Token(..)");
    let client = Cloudflare::new(fake.origin.clone()).unwrap();
    assert!(!format!("{client:?}").contains(TOKEN));
}

#[tokio::test]
async fn account_2fa_enforced_fails_when_false_and_records_email_2fa_caveat() {
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind",
            "type": "standard",
            "settings": { "enforce_twofactor": false }
        })))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::Failed
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == ACCOUNT_2FA_ENFORCED.id)
        .unwrap();
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Email 2FA"))
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn admins_2fa_resolves_iam_user_groups_and_fails_when_group_admin_lacks_2fa() {
    let fake = FakeCloudflare::start().await;
    // Ben only holds Administrator Read Only directly, but inherits Super Administrator via group.
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                member_json(
                    MEMBER_BEN,
                    "ben@northwind.example",
                    "accepted",
                    Some(false),
                    &["Administrator Read Only"],
                ),
            ],
            1,
            50,
            2,
            1,
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(collected.receipt.outcomes[ADMINS_2FA.id], Outcome::Failed);
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == ADMINS_2FA.id)
        .unwrap();
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("user group Platform Super Admins"))
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Email 2FA"))
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn all_members_2fa_respects_unset_none_and_normalized_exclusions_and_catches_tampering() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                member_json(
                    "mem-svc",
                    "SSO-Service@Northwind.Example",
                    "accepted",
                    Some(false),
                    &["Administrator Read Only"],
                ),
            ],
            1,
            50,
            2,
            1,
        ))],
    );

    // Unset -> InsufficientEvidence because verdict depends on excluded_member_emails.
    let unset = RuleSettings::defaults();
    let collected = harness.collect(&fake, &unset, None).await;
    assert_eq!(
        collected.receipt.outcomes[ALL_MEMBERS_2FA.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);

    // Confirmed none -> Failed.
    let confirmed_none = configured_settings();
    let collected = harness.collect(&fake, &confirmed_none, None).await;
    assert_eq!(
        collected.receipt.outcomes[ALL_MEMBERS_2FA.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // Excluded (case-insensitively normalized) -> Passed.
    let mut with_exclusion = configured_settings();
    with_exclusion.all_members_2fa = Settings::defaults(PARAMETERS[0].parameters)
        .with(
            EXCLUDED_MEMBER_EMAILS.key,
            EXCLUDED_MEMBER_EMAILS.normalized(SettingValue::Names {
                names: vec!["  sso-service@NORTHWIND.example  ".into()],
            }),
        )
        .into_vec();
    let collected = harness.collect(&fake, &with_exclusion, None).await;
    assert_eq!(
        collected.receipt.outcomes[ALL_MEMBERS_2FA.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // Tampering recorded settings to empty list must fail replay_judged.
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == ALL_MEMBERS_2FA.id)
        .unwrap();
    let mut record = portable::export(WORKSPACE, &check).unwrap().record;
    record["settings"] = serde_json::to_value(&confirmed_none.all_members_2fa).unwrap();
    let mut canonical = record.clone();
    canonical.sort_all_objects();
    let hex = digest(&serde_json::to_vec(&canonical).unwrap())
        .strip_prefix("sha256:")
        .unwrap()
        .to_owned();
    let tampered = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{hex}", ALL_MEMBERS_2FA.check_prefix),
        record,
    };
    assert!(tampered.replay_judged(RULES, &rules::JUDGES).is_err());
}

#[tokio::test]
async fn super_admin_count_checks_range_and_leaves_unset_as_insufficient() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);

    // Default unset -> InsufficientEvidence.
    let unset = RuleSettings::defaults();
    let collected = harness.collect(&fake, &unset, None).await;
    assert_eq!(
        collected.receipt.outcomes[SUPER_ADMIN_COUNT.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);

    // Fixture has 2 active Super Admins (Ana direct + Ben via IAM group).
    for (min, max, expected) in [
        (2, 4, Outcome::Passed),
        (3, 5, Outcome::Failed),
        (1, 1, Outcome::Failed),
    ] {
        let mut settings = configured_settings();
        settings.super_admin_count = Settings::defaults(PARAMETERS[1].parameters)
            .with(
                SUPER_ADMIN_COUNT_RANGE.key,
                SettingValue::Range { min, max },
            )
            .into_vec();
        let collected = harness.collect(&fake, &settings, None).await;
        assert_eq!(
            collected.receipt.outcomes[SUPER_ADMIN_COUNT.id], expected,
            "{min}..={max}"
        );
        verify_all_portable(&collected.receipt.inputs);
    }
}

#[tokio::test]
async fn leavers_removed_follows_hr_roster_grace_precedence_and_pending_memberships() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    let settings = configured_settings();
    let today = Utc::now().date_naive();

    // Missing HR roster -> InsufficientEvidence.
    let collected = harness.collect(&fake, &settings, None).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);

    // Incomplete HR roster -> InsufficientEvidence.
    let incomplete = sample_roster(Vec::new(), false);
    let collected = harness.collect(&fake, &settings, Some(&incomplete)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);

    // Nobody left -> NotApplicable.
    let active_only = sample_roster(
        vec![person(
            "p-ana",
            Status::Active,
            None,
            Some("ana@northwind.example"),
        )],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&active_only)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::NotApplicable
    );
    verify_all_portable(&collected.receipt.inputs);

    // Leaver with pending invitation past end_date + grace -> Failed!
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                member_json(
                    "mem-cleo",
                    "CLEO@northwind.example",
                    "pending",
                    Some(false),
                    &["Administrator Read Only"],
                ),
            ],
            1,
            50,
            2,
            1,
        ))],
    );
    let stale_leaver = sample_roster(
        vec![person(
            "p-cleo",
            Status::Leaver,
            Some(today - Duration::days(5)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&stale_leaver)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // Same leaver with leaver_grace_days UNSET -> InsufficientEvidence (SettingNotSet).
    let unset = RuleSettings::defaults();
    let collected = harness.collect(&fake, &unset, Some(&stale_leaver)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(check.blocking_settings(), &[LEAVER_GRACE_DAYS.key]);
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn leavers_removed_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    let settings = configured_settings();
    let now = Utc::now() - Duration::hours(1);
    let today = Utc::now().date_naive();

    // 1. Two active HR sources (BambooHR + Deel): removed leavers from both sources show
    //    per-person provenance, and active-overrides-leaver prevents false failure for Ana.
    let composed = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    person("b-ana", Status::Active, None, Some("ana@northwind.example")),
                    person(
                        "b-gone",
                        Status::Leaver,
                        Some(today - Duration::days(10)),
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
                    person(
                        "d-ana",
                        Status::Leaver,
                        Some(today - Duration::days(10)),
                        Some("ana@northwind.example"),
                    ),
                    person(
                        "d-gone",
                        Status::Leaver,
                        Some(today - Duration::days(10)),
                        Some("d-gone@northwind.example"),
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected = harness.collect(&fake, &settings, composed.single()).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::Passed
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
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
    verify_all_portable(&collected.receipt.inputs);

    // 2. Conflicting person between sources emits hr-roster-conflict-0, prevents false Pass ->
    //    InsufficientEvidence, and preserves Failed when a non-conflicting leaver still holds access.
    let conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    person(
                        "b-gone",
                        Status::Leaver,
                        Some(today - Duration::days(10)),
                        Some("b-gone@northwind.example"),
                    ),
                    person(
                        "b-carol",
                        Status::Active,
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
                people: vec![person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_conf = harness.collect(&fake, &settings, conflicted.single()).await;
    assert_eq!(
        collected_conf.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check_conf = rules::results(WORKSPACE, &collected_conf.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(
        check_conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );
    verify_all_portable(&collected_conf.receipt.inputs);

    // 2b. Non-conflicting failing leaver still produces Failed alongside an HR conflict.
    let conflicted_with_fail = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    person(
                        "b-ana",
                        Status::Leaver,
                        Some(today - Duration::days(10)),
                        Some("ana@northwind.example"),
                    ),
                    person(
                        "b-carol",
                        Status::Active,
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
                people: vec![person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_fail = harness
        .collect(&fake, &settings, conflicted_with_fail.single())
        .await;
    assert_eq!(
        collected_fail.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected_fail.receipt.inputs);

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 (not NotApplicable / nobody-left).
    let all_conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![person(
                    "b-carol",
                    Status::Active,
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
                people: vec![person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    Some("carol@northwind.example"),
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let collected_all = harness
        .collect(&fake, &settings, all_conflicted.single())
        .await;
    assert_eq!(
        collected_all.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check_all = rules::results(WORKSPACE, &collected_all.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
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
    verify_all_portable(&collected_all.receipt.inputs);

    // 4. Incomplete source in multi-HR composition names the incomplete provider.
    let partial = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![person(
                    "b-ana",
                    Status::Active,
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
    let collected_partial = harness.collect(&fake, &settings, partial.single()).await;
    assert_eq!(
        collected_partial.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check_partial = rules::results(WORKSPACE, &collected_partial.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(
        check_partial
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-roster"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );
    verify_all_portable(&collected_partial.receipt.inputs);

    // 5. Aliased Cloudflare member whose `user.email` matches a past-grace Leaver and whose
    //    membership `email` matches a conflicting HR person in `roster.conflicts` ->
    //    InsufficientEvidence (Ambiguous, NEVER Failed) with offline replay parity.
    let fake_aliased = FakeCloudflare::start().await;
    let harness_aliased = Harness::new(&fake_aliased);
    fake_aliased.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![json!({
                "id": "mem-aliased",
                "status": "accepted",
                "email": "carol@northwind.example",
                "user": {
                    "id": "usr-aliased",
                    "email": "ana@northwind.example",
                    "two_factor_authentication_enabled": true
                },
                "roles": [],
                "policies": []
            })],
            1,
            50,
            1,
        ))],
    );
    let collected_aliased = harness_aliased
        .collect(&fake_aliased, &settings, conflicted_with_fail.single())
        .await;
    assert_eq!(
        collected_aliased.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence,
        "aliased member shared between a Leaver and a conflicting HR person must not fail"
    );
    let check_aliased = rules::results(WORKSPACE, &collected_aliased.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(
        check_aliased
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    verify_all_portable(&collected_aliased.receipt.inputs);
}

#[tokio::test]
async fn audit_logs_active_handles_empty_events_with_and_without_window_and_missing_permission() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
        vec![Page::ok(envelope(json!([])))],
    );

    // Unset require_events_in_days -> readable endpoint passes even with 0 events.
    let unset = RuleSettings::defaults();
    let collected = harness.collect(&fake, &unset, None).await;
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // require_events_in_days = 7 with 0 events -> Failed.
    let with_days = configured_settings();
    let collected = harness.collect(&fake, &with_days, None).await;
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // Recent event within 7 days -> Passed.
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
        vec![Page::ok(envelope(json!([audit_event_json(3, "dash")])))],
    );
    let collected = harness.collect(&fake, &with_days, None).await;
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // HTTP 403 -> InsufficientEvidence naming Account Settings Read.
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            10000,
            "Authentication error",
        )],
    );
    let collected = harness.collect(&fake, &with_days, None).await;
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::InsufficientEvidence
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == AUDIT_LOGS_ACTIVE.id)
        .unwrap();
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ACCOUNT_SETTINGS_READ))
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn zone_tls_checks_fail_weak_settings_and_honor_exempt_zones() {
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![
                zone_json(ZONE_PROD_ID, "prod.northwind.example", "pro", "Pro", false),
                zone_json(
                    "zone-legacy",
                    "legacy.northwind.example",
                    "pro",
                    "Pro",
                    false,
                ),
                zone_json(
                    "zone-paused",
                    "paused.northwind.example",
                    "pro",
                    "Pro",
                    true,
                ),
            ],
            1,
            50,
            3,
            1,
        ))],
    );
    fake.set(
        "/client/v4/zones/zone-legacy/entitlements",
        vec![Page::ok(envelope(json!([waf_entitlement(true)])))],
    );
    fake.set(
        "/client/v4/zones/zone-legacy/settings/ssl",
        vec![Page::ok(setting_json("ssl", "flexible"))],
    );
    fake.set(
        "/client/v4/zones/zone-legacy/settings/always_use_https",
        vec![Page::ok(setting_json("always_use_https", "off"))],
    );
    fake.set(
        "/client/v4/zones/zone-legacy/settings/min_tls_version",
        vec![Page::ok(setting_json("min_tls_version", "1.0"))],
    );
    fake.set(
        "/client/v4/zones/zone-legacy/rulesets/phases/http_request_firewall_managed/entrypoint",
        vec![Page::ok(waf_ruleset_json(
            CLOUDFLARE_OWASP_RULESET_ID,
            true,
            None,
        ))],
    );

    // Unset exempt_zones -> InsufficientEvidence (verdict depends on exempt_zones).
    let unset = RuleSettings::defaults();
    let collected = harness.collect(&fake, &unset, None).await;
    for rule in [SSL_MODE_FULL_STRICT, ALWAYS_USE_HTTPS, MIN_TLS_VERSION] {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // Confirmed empty exempt_zones -> all 3 TLS rules Fail (while WAF with OWASP passes!).
    let confirmed_none = configured_settings();
    let collected = harness.collect(&fake, &confirmed_none, None).await;
    for rule in [SSL_MODE_FULL_STRICT, ALWAYS_USE_HTTPS, MIN_TLS_VERSION] {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::Failed,
            "{}",
            rule.id
        );
    }
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // Exempting legacy.northwind.example -> all 3 TLS rules Pass!
    let exempt_setting = Settings::defaults(PARAMETERS[4].parameters)
        .with(
            EXEMPT_ZONES.key,
            EXEMPT_ZONES.normalized(SettingValue::Names {
                names: vec!["LEGACY.northwind.example".into()],
            }),
        )
        .into_vec();
    let mut with_exempt = configured_settings();
    with_exempt.ssl_mode_full_strict = exempt_setting.clone();
    with_exempt.always_use_https = exempt_setting.clone();
    with_exempt.min_tls_version = exempt_setting;
    let collected = harness.collect(&fake, &with_exempt, None).await;
    for rule in [SSL_MODE_FULL_STRICT, ALWAYS_USE_HTTPS, MIN_TLS_VERSION] {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::Passed,
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // Verify full and 1.1 also fail.
    fake.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/ssl"),
        vec![Page::ok(setting_json("ssl", "full"))],
    );
    fake.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/min_tls_version"),
        vec![Page::ok(setting_json("min_tls_version", "1.1"))],
    );
    let collected = harness.collect(&fake, &with_exempt, None).await;
    assert_eq!(
        collected.receipt.outcomes[SSL_MODE_FULL_STRICT.id],
        Outcome::Failed
    );
    assert_eq!(
        collected.receipt.outcomes[MIN_TLS_VERSION.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn free_plan_waf_is_out_of_licence_never_fail_and_pro_waf_enforces_rules_and_permissions() {
    // 1. Free-plan zone -> InsufficientEvidence with OutOfLicence, NEVER Failed, health Verified!
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.seed_free_zone();
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    // Paid WAF endpoint was not even called on confirmed Free zone.
    assert_eq!(
        fake.hits(&format!(
            "/client/v4/zones/{ZONE_FREE_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        )),
        0
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Pro zone with log-only override -> Failed!
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            Some("log"),
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Pro zone with Free Managed Ruleset only -> Failed!
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json(
            "000000000000000000000000dfb893ba",
            true,
            None,
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 4. Pro zone with HTTP 403 -> InsufficientEvidence naming Zone WAF Read + permission false.
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    let granted = rules::granted(&collected.receipt.inputs);
    assert!(granted.contains(&(ZONE_WAF_READ, Some(false))));
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ZONE_WAF_READ))
    );
    verify_all_portable(&collected.receipt.inputs);

    // 5. Enterprise-plan zone with account-level managed WAF passes when zone entrypoint is 404,
    //    and reports missing Account WAF Read on HTTP 403.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind Ent",
            "type": "enterprise",
            "settings": { "enforce_twofactor": true }
        })))],
    );
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                ZONE_PROD_ID,
                "northwind.example",
                "enterprise",
                "Enterprise Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            10000,
            "Authentication error",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ACCOUNT_WAF_READ))
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn revoked_token_and_unreadable_token_file_record_exact_failures_and_stop_immediately() {
    let fake = FakeCloudflare::start().await;
    fake.revoke();
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert!(!collected.receipt.inputs.cloudflare_complete());
    for rule in RULES {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    assert_eq!(
        fake.hits(&format!(
            "/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"
        )),
        0
    );
    verify_all_portable(&collected.receipt.inputs);

    let fake = FakeCloudflare::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = Config::fixture(
        WORKSPACE,
        ACCOUNT_ID,
        fake.origin.clone(),
        dir.path().join("missing-token"),
    );
    let collected = observe(&config, &configured_settings(), None, super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert!(fake.requests().is_empty());
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn pagination_gap_and_rate_limit_never_pass_and_retry_after_waits_and_recovers() {
    // 1. Multi-page members: page 2 fails with 500 -> PaginationGap -> InsufficientEvidence.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![member_json(
                MEMBER_ANA,
                "ana@northwind.example",
                "accepted",
                Some(true),
                &["Super Administrator - All Privileges"],
            )],
            1,
            50,
            2,
            2,
        ))],
    );
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=2&per_page=50"),
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::PaginationGap));
    for rule in [
        ADMINS_2FA,
        ALL_MEMBERS_2FA,
        SUPER_ADMIN_COUNT,
        LEAVERS_REMOVED,
    ] {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // 2. HTTP 429 with retry-after: 0 retries and succeeds.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind",
                "type": "standard",
                "settings": { "enforce_twofactor": true }
            }))),
        ],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::Passed
    );
    assert_eq!(fake.hits(&format!("/client/v4/accounts/{ACCOUNT_ID}")), 2);

    // 3. HTTP 429 with no Retry-After stops immediately as RateLimited.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.account_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));
    verify_all_portable(&collected.receipt.inputs);
}

#[test]
fn deployment_settings_validate_account_id_and_refuse_demo_or_missing_oidc() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    let lookup = |entries: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );

    let base = [
        ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", WORKSPACE),
        ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", ACCOUNT_ID),
        (
            "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
            "/run/secrets/cloudflare_token",
        ),
    ];
    let config = Config::from_settings(&policy, true, lookup(&base))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), WORKSPACE);
    assert_eq!(config.target(), ACCOUNT_ID);
    assert_eq!(config.token_file(), "/run/secrets/cloudflare_token");

    // Debug must never print the secret file path.
    let debug = format!("{config:?}");
    assert!(!debug.contains("/run/secrets"));
    assert!(debug.contains(WORKSPACE));
    assert!(debug.contains(ACCOUNT_ID));

    // Refuses public demo, missing shared OIDC, demo workspace, and invalid account IDs.
    assert!(Config::from_settings(&demo, true, lookup(&base)).is_err());
    assert!(Config::from_settings(&policy, false, lookup(&base)).is_err());
    assert!(
        Config::from_settings(
            &policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE", "demo"),
                ("OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID", ACCOUNT_ID),
                ("OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE", "/run/secrets/cf"),
            ])
        )
        .is_err()
    );
    for bad_id in ["", "bad/id", "has space", &"a".repeat(65)] {
        assert!(!valid_account_id(bad_id), "{bad_id}");
    }
    for good_id in [ACCOUNT_ID, "acct_northwind-01"] {
        assert!(valid_account_id(good_id), "{good_id}");
    }
}

#[test]
fn retry_after_parses_seconds_and_http_dates() {
    let now = Utc::now();
    assert_eq!(
        retry_after("12", now),
        Some(std::time::Duration::from_secs(12))
    );
    assert_eq!(retry_after("0", now), Some(std::time::Duration::ZERO));
    assert_eq!(retry_after("not-a-date", now), None);
    let future = (now + Duration::seconds(30))
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    assert!(retry_after(&future, now).is_some());
}

#[test]
fn test_settings_parameters_have_no_defaults_and_normalize_inputs() {
    for rule_params in PARAMETERS {
        for param in rule_params.parameters {
            assert!(
                param.default.is_none(),
                "parameter {} must have no invented default",
                param.key
            );
        }
    }
    assert!(EXCLUDED_MEMBER_EMAILS.accepts(&SettingValue::Names {
        names: vec!["Alice@Northwind.Example".into()],
    }));
    assert!(!EXCLUDED_MEMBER_EMAILS.accepts(&SettingValue::Names {
        names: vec!["not-an-email".into()],
    }));
    assert_eq!(
        EXCLUDED_MEMBER_EMAILS.normalized(SettingValue::Names {
            names: vec![
                " Bob@Example.com ".into(),
                "alice@example.com".into(),
                "ALICE@example.com".into(),
            ],
        }),
        SettingValue::Names {
            names: vec!["alice@example.com".into(), "bob@example.com".into()],
        }
    );
    assert!(EXEMPT_ZONES.accepts(&SettingValue::Names {
        names: vec!["example.com".into(), ZONE_PROD_ID.into()],
    }));
    assert!(!EXEMPT_ZONES.accepts(&SettingValue::Names {
        names: vec!["bad zone/name".into()],
    }));
    assert!(SUPER_ADMIN_COUNT_RANGE.accepts(&SettingValue::Range { min: 2, max: 4 }));
    assert!(!SUPER_ADMIN_COUNT_RANGE.accepts(&SettingValue::Range { min: 5, max: 2 }));
    assert!(LEAVER_GRACE_DAYS.accepts(&SettingValue::Days { days: 0 }));
    assert!(REQUIRE_EVENTS_IN_DAYS.accepts(&SettingValue::Days { days: 7 }));
}

#[tokio::test]
async fn large_zone_account_exports_within_portable_size_limit() {
    let fake = FakeCloudflare::start().await;
    let mut zones: Vec<Value> = Vec::new();
    for i in 0..120u32 {
        let id = format!("zone-{i:04}");
        let name = format!("z{i:04}.northwind.example");
        zones.push(zone_json(&id, &name, "pro", "Pro Website", false));
        fake.set(
            &format!("/client/v4/zones/{id}/entitlements"),
            vec![Page::ok(envelope(json!([waf_entitlement(true)])))],
        );
        fake.set(
            &format!("/client/v4/zones/{id}/settings/ssl"),
            vec![Page::ok(setting_json(
                "ssl",
                if i == 119 { "flexible" } else { "strict" },
            ))],
        );
        fake.set(
            &format!("/client/v4/zones/{id}/settings/always_use_https"),
            vec![Page::ok(setting_json("always_use_https", "on"))],
        );
        fake.set(
            &format!("/client/v4/zones/{id}/settings/min_tls_version"),
            vec![Page::ok(setting_json("min_tls_version", "1.2"))],
        );
        fake.set(
            &format!(
                "/client/v4/zones/{id}/rulesets/phases/http_request_firewall_managed/entrypoint"
            ),
            vec![Page::ok(waf_ruleset_json(
                CLOUDFLARE_MANAGED_RULESET_ID,
                true,
                None,
            ))],
        );
    }
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(zones, 1, 50, 120, 1))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[SSL_MODE_FULL_STRICT.id],
        Outcome::Failed
    );
    assert_eq!(
        collected.receipt.outcomes[ALWAYS_USE_HTTPS.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn zone_entitlements_decodes_numeric_feature_id_and_ignores_deleted_entitlements() {
    // 1. Documented Cloudflare `/zones/{zone_id}/entitlements` 200 payload shape with numeric
    //    `int64` `feature.id` values and mixed allocation types (`max_count`, `bool`,
    //    `enum_number`).
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/entitlements"),
        vec![Page::ok(envelope(json!([
            {
                "allocation": { "type": "max_count", "value": 3 },
                "created_date": "2021-09-17T20:33:36.000000",
                "deleted_date": "",
                "edited_date": "2021-09-17T20:34:01.000000",
                "feature": {
                    "feature_set": "page_rules",
                    "id": 1,
                    "key": "page_rules",
                    "name": "Page Rules"
                },
                "id": "page_rules"
            },
            {
                "allocation": { "type": "bool", "value": true },
                "created_date": "2021-09-17T20:39:02.000000",
                "deleted_date": "",
                "edited_date": "2021-09-17T20:39:11.000000",
                "feature": {
                    "feature_set": "argo",
                    "id": 38,
                    "key": "argo.allow_tiered_caching",
                    "name": "Argo Tiered Cache"
                },
                "id": "argo.allow_tiered_caching"
            },
            {
                "allocation": { "type": "enum_number", "value": [10, 60, 600, 3600] },
                "created_date": "2021-09-17T20:47:36.000000",
                "deleted_date": "",
                "edited_date": "2021-09-17T20:47:43.000000",
                "feature": {
                    "feature_set": "rate_limiting",
                    "id": 32,
                    "key": "rate_limiting.sampling_period_secs",
                    "name": "rate_limiting.sampling_period_secs"
                },
                "id": "rate_limiting.sampling_period_secs"
            },
            {
                "allocation": { "type": "bool", "value": true },
                "created_date": "2021-09-17T20:50:00.000000",
                "deleted_date": "",
                "edited_date": "2021-09-17T20:50:00.000000",
                "feature": {
                    "feature_set": "waf",
                    "id": 99,
                    "key": "waf.managed_rulesets",
                    "name": "WAF Managed Rulesets"
                },
                "id": "waf.managed_rulesets"
            }
        ])))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    let zone_obs = &collected.receipt.inputs.zones[0];
    assert_eq!(zone_obs.entitlements_error, None);
    let feature_ids: Vec<Option<i64>> = zone_obs
        .entitlements
        .iter()
        .map(|entry| entry.feature_id)
        .collect();
    assert_eq!(feature_ids, vec![Some(1), Some(38), Some(32), Some(99)]);
    verify_all_portable(&collected.receipt.inputs);

    // 2. Deleted paid-WAF entitlement (`deleted_date` non-empty) on a Free zone must be ignored so
    //    the zone stays `OutOfLicence` rather than falsely becoming `Entitled` and failing.
    let fake = FakeCloudflare::start().await;
    fake.seed_free_zone();
    fake.set(
        &format!("/client/v4/zones/{ZONE_FREE_ID}/entitlements"),
        vec![Page::ok(envelope(json!([
            {
                "allocation": { "type": "bool", "value": true },
                "created_date": "2021-09-17T20:50:00.000000",
                "deleted_date": "2025-01-15T10:00:00.000000",
                "edited_date": "2025-01-15T10:00:00.000000",
                "feature": {
                    "feature_set": "waf",
                    "id": 99,
                    "key": "waf.managed_rulesets",
                    "name": "WAF Managed Rulesets"
                },
                "id": "waf.managed_rulesets"
            }
        ])))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.zones[0].entitlements.is_empty());
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::OutOfLicence]
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn account_waf_fallback_checks_enterprise_zones_standard_accounts_and_expressions() {
    let seed_zone_tls = |fake: &FakeCloudflare, zone_id: &str| {
        fake.set(
            &format!("/client/v4/zones/{zone_id}/entitlements"),
            vec![Page::ok(envelope(json!([waf_entitlement(true)])))],
        );
        fake.set(
            &format!("/client/v4/zones/{zone_id}/settings/ssl"),
            vec![Page::ok(setting_json("ssl", "strict"))],
        );
        fake.set(
            &format!("/client/v4/zones/{zone_id}/settings/always_use_https"),
            vec![Page::ok(setting_json("always_use_https", "on"))],
        );
        fake.set(
            &format!("/client/v4/zones/{zone_id}/settings/min_tls_version"),
            vec![Page::ok(setting_json("min_tls_version", "1.2"))],
        );
    };

    // 1. Mixed Enterprise + Pro zones on an Enterprise account: account-level WAF covers ONLY
    //    the Enterprise zone; the Pro zone lacking zone-level WAF must fail (never false pass).
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind Ent",
            "type": "enterprise",
            "settings": { "enforce_twofactor": true }
        })))],
    );
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![
                zone_json(
                    "zone-ent",
                    "ent.northwind.example",
                    "enterprise",
                    "Enterprise Website",
                    false,
                ),
                zone_json(
                    "zone-pro",
                    "shop.northwind.example",
                    "pro",
                    "Pro Website",
                    false,
                ),
            ],
            1,
            50,
            2,
            1,
        ))],
    );
    seed_zone_tls(&fake, "zone-ent");
    seed_zone_tls(&fake, "zone-pro");
    fake.set(
        "/client/v4/zones/zone-ent/rulesets/phases/http_request_firewall_managed/entrypoint",
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    fake.set(
        "/client/v4/zones/zone-pro/rulesets/phases/http_request_firewall_managed/entrypoint",
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Non-Enterprise zone HTTP 403 on `Zone WAF Read` must NEVER be masked by an account-level
    //    WAF ruleset: must report `InsufficientEvidence` naming `Zone WAF Read`.
    fake.set(
        "/client/v4/zones/zone-pro/rulesets/phases/http_request_firewall_managed/entrypoint",
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert!(rules::granted(&collected.receipt.inputs).contains(&(ZONE_WAF_READ, Some(false))));
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ZONE_WAF_READ))
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. A `"standard"` account holding an Enterprise-plan zone (`enterprise_zone_quota`) covered
    //    at account level must query `account_waf_entrypoint` and pass.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind Standard With Ent Zone",
            "type": "standard",
            "legacy_flags": {
                "enterprise_zone_quota": { "available": 1, "current": 1, "maximum": 2 }
            },
            "settings": { "enforce_twofactor": true }
        })))],
    );
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                "zone-ent",
                "prod.northwind.example",
                "enterprise",
                "Enterprise Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    seed_zone_tls(&fake, "zone-ent");
    fake.set(
        "/client/v4/zones/zone-ent/rulesets/phases/http_request_firewall_managed/entrypoint",
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 4. Account-level execute rule scoped only to `staging.northwind.example` leaves
    //    `prod.northwind.example` uncovered -> must fail, not falsely pass.
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.name eq \"staging.northwind.example\" and cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 5. Account-level execute rule using `cf.zone.name in {...}` covering `prod.northwind.example`
    //    passes cleanly.
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "(cf.zone.name in {\"staging.northwind.example\" \"prod.northwind.example\"}) and cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 6. Account-level execute rule with a partial/unprovable expression (e.g., URI path or
    //    `http.host` predicate) returns `InsufficientEvidence` rather than falsely passing.
    fake.set(
        &format!(
            "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "(http.request.uri.path starts_with \"/admin\") and cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn enterprise_per_zone_waf_skips_account_waf_fallback_and_stays_verified_on_403() {
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![Page::ok(envelope(json!({
            "id": ACCOUNT_ID,
            "name": "Northwind Ent",
            "type": "enterprise",
            "settings": { "enforce_twofactor": true }
        })))],
    );
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                ZONE_PROD_ID,
                "northwind.example",
                "enterprise",
                "Enterprise Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    let account_waf_path = format!(
        "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );
    fake.set(
        &account_waf_path,
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            10000,
            "Authentication error",
        )],
    );

    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(fake.hits(&account_waf_path), 0);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    for rule in RULES {
        assert_eq!(
            collected.receipt.outcomes.get(rule.id),
            Some(&Outcome::Passed),
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // Even if a stored receipt carries an unneeded optional account WAF 403 error while every
    // Enterprise zone already enforces zone-level WAF, `api_errors` and `cloudflare_complete`
    // ignore it.
    let mut replay_inputs = collected.receipt.inputs.clone();
    replay_inputs.account_waf_checked = true;
    replay_inputs.account_waf_error = Some(SourceError::PermissionDenied);
    assert!(replay_inputs.api_errors().is_empty());
    assert!(replay_inputs.cloudflare_complete());
    assert_eq!(
        rules::assess(&replay_inputs)[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
}

#[tokio::test]
async fn leavers_removed_flags_email_less_members_and_fails_duplicate_provider_members() {
    let today = Utc::now().date_naive();
    let settings = configured_settings();

    // 1. Active member lacking a non-empty email prevents an unmatched leaver from passing:
    //    settles to `InsufficientEvidence` (`SourceUnavailable`) with an evidence-gap observation.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                json!({
                    "id": "mem-no-email",
                    "status": "accepted",
                    "email": null,
                    "user": {
                        "id": "usr-no-email",
                        "email": "   ",
                        "two_factor_authentication_enabled": true
                    },
                    "roles": [],
                    "policies": []
                }),
            ],
            1,
            50,
            2,
        ))],
    );
    let cleo_roster = sample_roster(
        vec![person(
            "p-cleo",
            Status::Leaver,
            Some(today - Duration::days(10)),
            Some("cleo@northwind.example"),
        )],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&cleo_roster)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "evidence-gap-members-without-email"
                && obs.detail.contains("mem-no-email"))
    );
    let summary = check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .expect("summary observation must exist");
    assert!(
        summary.detail.contains("Removed: 0.") && summary.detail.contains("Undecided: 1."),
        "summary must count unmatched leavers as undecided when email-less members exist: {}",
        summary.detail
    );
    let cleo_obs = check
        .observations()
        .iter()
        .find(|obs| obs.key == "who-left-1-p-cleo")
        .expect("unmatched leaver must use order-1 undecided key");
    assert_eq!(cleo_obs.label, "Undecided");
    assert!(
        cleo_obs.detail.contains("cleo@northwind.example")
            && cleo_obs.detail.contains("no email address"),
        "unexpected per-leaver detail: {}",
        cleo_obs.detail
    );
    assert!(
        !check
            .observations()
            .iter()
            .any(|obs| obs.key == "who-left-3-p-cleo")
    );
    verify_all_portable(&collected.receipt.inputs);

    // 1b. Unmatched leaver with email-less member (`order == 1`, Undecided) sorts ahead of a
    //     `NotDue` leaver (`order == 2`) and summary tallies both accurately.
    let undecided_and_not_due = sample_roster(
        vec![
            person(
                "p-ana-notdue",
                Status::Leaver,
                Some(today),
                Some("ana@northwind.example"),
            ),
            person(
                "p-cleo",
                Status::Leaver,
                Some(today - Duration::days(10)),
                Some("cleo@northwind.example"),
            ),
        ],
        true,
    );
    let collected = harness
        .collect(&fake, &settings, Some(&undecided_and_not_due))
        .await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    let summary = check
        .observations()
        .iter()
        .find(|obs| obs.key == "summary")
        .expect("summary observation must exist");
    assert!(
        summary.detail.contains("Removed: 0.")
            && summary.detail.contains("Not due yet: 1.")
            && summary.detail.contains("Undecided: 1."),
        "unexpected summary detail: {}",
        summary.detail
    );
    let undecided_pos = check
        .observations()
        .iter()
        .position(|obs| obs.key == "who-left-1-p-cleo" && obs.label == "Undecided")
        .expect("undecided leaver observation missing");
    let not_due_pos = check
        .observations()
        .iter()
        .position(|obs| obs.key == "who-left-2-p-ana-notdue" && obs.label == "Not due yet")
        .expect("not-due leaver observation missing");
    assert!(
        undecided_pos < not_due_pos,
        "undecided leaver must sort ahead of not-due leaver"
    );
    verify_all_portable(&collected.receipt.inputs);

    // 1c. Zero HR leavers with an email-less Cloudflare member stays `NotApplicable` and
    //     `Complete` (no coverage degradation when nobody left to judge).
    let zero_leavers = sample_roster(
        vec![person(
            "p-ana",
            Status::Active,
            None,
            Some("ana@northwind.example"),
        )],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&zero_leavers)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::NotApplicable
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(check.collection().coverage.reasons().is_empty());
    verify_all_portable(&collected.receipt.inputs);

    // 1d. When every active/pending Cloudflare member lacks an email (`by_email.is_empty()`),
    //     coverage degrades to `Unknown` (`SourceUnavailable`) rather than `Partial`.
    let fake_all_missing = FakeCloudflare::start().await;
    fake_all_missing.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![json!({
                "id": "mem-only-no-email",
                "status": "accepted",
                "email": null,
                "user": {
                    "id": "usr-only-no-email",
                    "email": "   ",
                    "two_factor_authentication_enabled": true
                },
                "roles": [],
                "policies": []
            })],
            1,
            50,
            1,
        ))],
    );
    let collected = harness
        .collect(&fake_all_missing, &settings, Some(&cleo_roster))
        .await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Confirmed matched leaver failure stays `Failed` even when another member lacks an email.
    let both_roster = sample_roster(
        vec![
            person(
                "p-cleo",
                Status::Leaver,
                Some(today - Duration::days(10)),
                Some("cleo@northwind.example"),
            ),
            person(
                "p-ana",
                Status::Leaver,
                Some(today - Duration::days(5)),
                Some("ana@northwind.example"),
            ),
        ],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&both_roster)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::Failed
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "evidence-gap-members-without-email")
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Single HR leaver matching multiple active/pending Cloudflare records (e.g. accepted +
    //    pending) must fail once past grace rather than being marked `Ambiguous`.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                member_json(
                    "mem-ben-accepted",
                    "ben@northwind.example",
                    "accepted",
                    Some(true),
                    &["Administrator Read Only"],
                ),
                member_json(
                    "mem-ben-pending",
                    "BEN@northwind.example",
                    "pending",
                    Some(false),
                    &["Administrator Read Only"],
                ),
            ],
            1,
            50,
            3,
        ))],
    );
    let ben_roster = sample_roster(
        vec![person(
            "p-ben",
            Status::Leaver,
            Some(today - Duration::days(5)),
            Some("ben@northwind.example"),
        )],
        true,
    );
    let collected = harness.collect(&fake, &settings, Some(&ben_roster)).await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::Failed
    );
    let check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == LEAVERS_REMOVED.id)
        .unwrap();
    assert!(check.observations().iter().any(|obs| {
        obs.source.contains("mem-ben-accepted") && obs.source.contains("mem-ben-pending")
    }));
    verify_all_portable(&collected.receipt.inputs);

    // 4. HR-side collision (two HR roster people sharing one email) remains `Ambiguous` ->
    //    `InsufficientEvidence`.
    let hr_collision_roster = sample_roster(
        vec![
            person(
                "p-ben-1",
                Status::Leaver,
                Some(today - Duration::days(5)),
                Some("ben@northwind.example"),
            ),
            person(
                "p-ben-2",
                Status::Active,
                None,
                Some("BEN@northwind.example"),
            ),
        ],
        true,
    );
    let collected = harness
        .collect(&fake, &settings, Some(&hr_collision_roster))
        .await;
    assert_eq!(
        collected.receipt.outcomes[LEAVERS_REMOVED.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn decodes_explicit_null_optional_fields_and_rejects_missing_result_wrapper() {
    // 1. Explicit JSON `null` for optional arrays and strings (`errors`, `roles`, `policies`,
    //    `permission_groups`, `rules`, `status`, `id`, `name`) decodes cleanly to empty defaults.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(json!({
            "success": true,
            "errors": null,
            "messages": null,
            "result": [
                {
                    "id": MEMBER_ANA,
                    "status": "accepted",
                    "email": "ana@northwind.example",
                    "user": {
                        "id": "usr-ana",
                        "email": "ana@northwind.example",
                        "two_factor_authentication_enabled": true
                    },
                    "roles": null,
                    "policies": [
                        {
                            "id": null,
                            "access": "allow",
                            "permission_groups": [
                                { "id": null, "name": "Super Administrator - All Privileges" },
                                { "id": null, "name": null }
                            ]
                        },
                        {
                            "id": null,
                            "access": "allow",
                            "permission_groups": null
                        }
                    ]
                },
                {
                    "id": MEMBER_BEN,
                    "status": "accepted",
                    "email": "ben@northwind.example",
                    "user": {
                        "id": "usr-ben",
                        "email": "ben@northwind.example",
                        "two_factor_authentication_enabled": true
                    },
                    "roles": [
                        { "id": null, "name": "Super Administrator - All Privileges" },
                        { "id": null, "name": null }
                    ],
                    "policies": null
                },
                {
                    "id": "mem-null-status",
                    "status": null,
                    "email": "inactive@northwind.example",
                    "user": null,
                    "roles": null,
                    "policies": null
                }
            ],
            "result_info": {
                "page": 1,
                "per_page": 50,
                "count": 3,
                "total_count": 3
            }
        }))],
    );
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=1&per_page=500"),
        vec![Page::ok(json!({
            "success": true,
            "errors": null,
            "result": [
                {
                    "id": "grp-null-policies",
                    "name": null,
                    "policies": null
                }
            ],
            "result_info": {
                "page": 1,
                "per_page": 500,
                "count": 1,
                "total_count": 1
            }
        }))],
    );
    fake.set(
        &format!(
            "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
        ),
        vec![Page::ok(json!({
            "success": true,
            "errors": null,
            "result": {
                "id": null,
                "version": "1",
                "rules": null
            }
        }))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    assert_eq!(collected.receipt.outcomes[ADMINS_2FA.id], Outcome::Passed);
    assert_eq!(
        collected.receipt.outcomes[ALL_MEMBERS_2FA.id],
        Outcome::Passed
    );
    assert_eq!(
        collected.receipt.outcomes[SUPER_ADMIN_COUNT.id],
        Outcome::Passed
    );
    // `"rules": null` decodes cleanly as empty rules -> Pro zone fails WAF instead of InvalidResponse.
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Missing top-level `result` wrapper on HTTP 200 `{"success": true}` must fail with
    //    `SourceError::InvalidResponse` instead of silently defaulting to an empty list and passing.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/logs/audit"),
        vec![Page::ok(json!({ "success": true, "errors": [] }))],
    );
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50"),
        vec![Page::ok(json!({ "success": true, "errors": [] }))],
    );
    fake.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/entitlements"),
        vec![Page::ok(json!({ "success": true, "errors": [] }))],
    );
    let collected = harness
        .collect(&fake, &RuleSettings::defaults(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.audit_logs_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.inputs.zones[0].entitlements_error,
        Some(SourceError::InvalidResponse)
    );
    verify_all_portable(&collected.receipt.inputs);

    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(json!({ "success": true, "errors": [] }))],
    );
    let collected = harness
        .collect(&fake, &RuleSettings::defaults(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.zones_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected.receipt.outcomes[SSL_MODE_FULL_STRICT.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn zone_permissions_403_attribution_and_total_count_only_multipage_pagination() {
    // 1. HTTP 403 on `/zones` -> `Zone Read` `granted == Some(false)` and all 4 zone checks
    //    report `MissingPermission` naming `Zone Read`.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert!(rules::granted(&collected.receipt.inputs).contains(&(ZONE_READ, Some(false))));
    let checks = rules::results(WORKSPACE, &collected.receipt.inputs);
    for rule in [
        SSL_MODE_FULL_STRICT,
        ALWAYS_USE_HTTPS,
        MIN_TLS_VERSION,
        WAF_MANAGED_RULES_ENABLED,
    ] {
        let check = checks
            .iter()
            .find(|c| c.collection().rule.id == rule.id)
            .unwrap();
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission],
            "{}",
            rule.id
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(ZONE_READ)),
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // 2. HTTP 403 on `/zones/{id}/entitlements` -> `Zone Read` `granted == Some(false)` and
    //    `WAF_MANAGED_RULES_ENABLED` names `Zone Read`.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/zones/{ZONE_PROD_ID}/entitlements"),
        vec![Page::cf_error(
            StatusCode::FORBIDDEN,
            9109,
            "Unauthorized to access requested resource",
        )],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert!(rules::granted(&collected.receipt.inputs).contains(&(ZONE_READ, Some(false))));
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        waf_check.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(ZONE_READ))
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. HTTP 403 on `/zones/{id}/settings/*` -> `Zone Settings Read` `granted == Some(false)` and
    //    all 3 TLS checks report `MissingPermission` naming `Zone Settings Read` while WAF passes.
    let fake = FakeCloudflare::start().await;
    for setting in ["ssl", "always_use_https", "min_tls_version"] {
        fake.set(
            &format!("/client/v4/zones/{ZONE_PROD_ID}/settings/{setting}"),
            vec![Page::cf_error(
                StatusCode::FORBIDDEN,
                9109,
                "Unauthorized to access requested resource",
            )],
        );
    }
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert!(rules::granted(&collected.receipt.inputs).contains(&(ZONE_SETTINGS_READ, Some(false))));
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    let checks = rules::results(WORKSPACE, &collected.receipt.inputs);
    for rule in [SSL_MODE_FULL_STRICT, ALWAYS_USE_HTTPS, MIN_TLS_VERSION] {
        let check = checks
            .iter()
            .find(|c| c.collection().rule.id == rule.id)
            .unwrap();
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::InsufficientEvidence,
            "{}",
            rule.id
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::MissingPermission],
            "{}",
            rule.id
        );
        assert!(
            check
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(ZONE_SETTINGS_READ)),
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // 4. Multi-page pagination using Cloudflare's `total_count`-only `result_info` shape (without
    //    `total_pages`) across `/members` and `/iam/user_groups`.
    let fake = FakeCloudflare::start().await;
    let members_p1 = format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=1&per_page=50");
    let members_p2 = format!("/client/v4/accounts/{ACCOUNT_ID}/members?page=2&per_page=50");
    fake.set(
        &members_p1,
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![
                member_json(
                    MEMBER_ANA,
                    "ana@northwind.example",
                    "accepted",
                    Some(true),
                    &["Super Administrator - All Privileges"],
                ),
                member_json(
                    MEMBER_BEN,
                    "ben@northwind.example",
                    "accepted",
                    Some(true),
                    &["Administrator Read Only"],
                ),
            ],
            1,
            50,
            3,
        ))],
    );
    fake.set(
        &members_p2,
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![member_json(
                MEMBER_CORA,
                "cora@northwind.example",
                "accepted",
                Some(true),
                &["Administrator"],
            )],
            2,
            50,
            3,
        ))],
    );
    let groups_p1 = format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=1&per_page=500");
    let groups_p2 = format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=2&per_page=500");
    fake.set(
        &groups_p1,
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![json!({
                "id": GROUP_ADMINS,
                "name": "Platform Super Admins",
                "policies": [
                    {
                        "id": "pol-1",
                        "access": "allow",
                        "permission_groups": [
                            {"id": "pg-sa", "name": "Super Administrator - All Privileges"}
                        ]
                    }
                ]
            })],
            1,
            500,
            2,
        ))],
    );
    fake.set(
        &groups_p2,
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![json!({
                "id": "grp-readers",
                "name": "Read Only Viewers",
                "policies": []
            })],
            2,
            500,
            2,
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(fake.hits(&members_p1), 1);
    assert_eq!(fake.hits(&members_p2), 1);
    assert_eq!(fake.hits(&groups_p1), 1);
    assert_eq!(fake.hits(&groups_p2), 1);
    assert_eq!(collected.receipt.inputs.members.len(), 3);
    assert_eq!(collected.receipt.inputs.user_groups.len(), 2);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(collected.receipt.inputs.cloudflare_complete());
    for rule in RULES {
        assert_eq!(
            collected.receipt.outcomes[rule.id],
            Outcome::Passed,
            "{}",
            rule.id
        );
    }
    verify_all_portable(&collected.receipt.inputs);

    // 5. `total_count`-only pagination stops with `PaginationGap` if a subsequent page is empty
    //    before reaching `total_count`.
    fake.set(
        &members_p2,
        vec![Page::ok(paged_envelope_without_total_pages(
            Vec::new(),
            2,
            50,
            3,
        ))],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.members_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.outcomes[ALL_MEMBERS_2FA.id],
        Outcome::InsufficientEvidence
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn ratelimit_reset_audit_direction_desc_and_zero_day_window_behave_cleanly() {
    // 1. Unit tests for Cloudflare's structured-field `Ratelimit` header parser.
    assert_eq!(
        ratelimit_reset("\"default\";r=50;t=30, \"burst\";r=0;t=120"),
        Some(std::time::Duration::from_secs(120))
    );
    assert_eq!(
        ratelimit_reset("\"default\";r=0;t=30, \"burst\";r=10;t=120"),
        Some(std::time::Duration::from_secs(30))
    );
    assert_eq!(
        ratelimit_reset("\"a\";r=0;t=15, \"b\";r=0;t=45"),
        Some(std::time::Duration::from_secs(45))
    );
    assert_eq!(
        ratelimit_reset("\"default\";r=50;t=30, \"burst\";r=10;t=120"),
        Some(std::time::Duration::from_secs(120))
    );
    assert_eq!(
        ratelimit_reset("\"policy,with,comma\";r=0;t=25"),
        Some(std::time::Duration::from_secs(25))
    );
    assert_eq!(
        ratelimit_reset("r=0, t=5"),
        Some(std::time::Duration::from_secs(5))
    );
    assert_eq!(ratelimit_reset(""), None);
    assert_eq!(ratelimit_reset("\"default\";r=0;t=bad"), None);

    // 2. End-to-end 429 handling: when `default` has `r=50;t=0` and `burst` is exhausted with
    //    `r=0;t=999` (past the run lease), client picks `t=999` and stops immediately as
    //    `RateLimited` without sleeping 0s on `default`.
    let fake = FakeCloudflare::start().await;
    let harness = Harness::new(&fake);
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS)
                .header("ratelimit", "\"default\";r=50;t=0, \"burst\";r=0;t=999"),
        ],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.inputs.account_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(fake.hits(&format!("/client/v4/accounts/{ACCOUNT_ID}")), 1);

    // 3. When `burst` is exhausted with `r=0;t=0` while `default` has `r=50;t=999`, client picks
    //    `t=0`, retries, and succeeds.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}"),
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS)
                .header("ratelimit", "\"default\";r=50;t=999, \"burst\";r=0;t=0"),
            Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind",
                "type": "standard",
                "settings": { "enforce_twofactor": true }
            }))),
        ],
    );
    let collected = harness
        .collect(&fake, &configured_settings(), Some(&clean_roster()))
        .await;
    assert_eq!(fake.hits(&format!("/client/v4/accounts/{ACCOUNT_ID}")), 2);
    assert_eq!(
        collected.receipt.outcomes[ACCOUNT_2FA_ENFORCED.id],
        Outcome::Passed
    );

    // 4. Audit Logs v2 query explicitly includes `direction=desc`.
    assert!(
        fake.requests()
            .iter()
            .any(|(_, path)| path.contains("/logs/audit?") && path.contains("direction=desc")),
        "expected /logs/audit query to pass direction=desc explicitly"
    );

    // 5. `require_events_in_days = 0` settles cleanly to `InsufficientEvidence` (neither false
    //    failure on active accounts nor false pass), and replays identically offline.
    let mut zero_days = configured_settings();
    zero_days.audit_logs_active = Settings::defaults(PARAMETERS[3].parameters)
        .with(REQUIRE_EVENTS_IN_DAYS.key, SettingValue::Days { days: 0 })
        .into_vec();
    let collected = harness
        .collect(&fake, &zero_days, Some(&clean_roster()))
        .await;
    assert_eq!(
        collected.receipt.outcomes[AUDIT_LOGS_ACTIVE.id],
        Outcome::InsufficientEvidence
    );
    let audit_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == AUDIT_LOGS_ACTIVE.id)
        .unwrap();
    assert!(
        audit_check
            .observations()
            .iter()
            .any(|obs| obs.key == "invalid-setting-require-events-in-days")
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn duplicate_user_groups_and_group_member_errors_deduplicate_cleanly() {
    // 1. Multi-page `/iam/user_groups` returning the same `group.id` on pages 1 and 2 must only
    //    fetch `/iam/user_groups/{group.id}/members` once.
    let fake = FakeCloudflare::start().await;
    let admin_group = json!({
        "id": GROUP_ADMINS,
        "name": "Platform Super Admins",
        "policies": [
            {
                "id": "pol-1",
                "access": "allow",
                "permission_groups": [
                    {"id": "pg-sa", "name": "Super Administrator - All Privileges"}
                ]
            }
        ]
    });
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=1&per_page=500"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![admin_group.clone()],
            1,
            500,
            2,
        ))],
    );
    fake.set(
        &format!("/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups?page=2&per_page=500"),
        vec![Page::ok(paged_envelope_without_total_pages(
            vec![admin_group],
            2,
            500,
            2,
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    let group_members_path = format!(
        "/client/v4/accounts/{ACCOUNT_ID}/iam/user_groups/{GROUP_ADMINS}/members?page=1&per_page=500"
    );
    assert_eq!(fake.hits(&group_members_path), 1);
    assert_eq!(collected.receipt.inputs.group_members.len(), 1);
    assert_eq!(collected.receipt.outcomes[ADMINS_2FA.id], Outcome::Passed);
    assert_eq!(
        collected.receipt.outcomes[SUPER_ADMIN_COUNT.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Even if stored `Inputs.group_members` contains duplicate `group_id` listings with
    //    distinct errors, `check_admins_2fa` and `check_super_admin_count` deduplicate via
    //    `latest_by_id` so observation keys remain unique and portable verification succeeds.
    let mut dup_inputs = collected.receipt.inputs.clone();
    dup_inputs.group_members = vec![
        GroupMembersListing {
            group_id: GROUP_ADMINS.to_owned(),
            group_name: "Platform Super Admins".to_owned(),
            members: Vec::new(),
            error: Some(SourceError::Unavailable),
        },
        GroupMembersListing {
            group_id: GROUP_ADMINS.to_owned(),
            group_name: "Platform Super Admins".to_owned(),
            members: Vec::new(),
            error: Some(SourceError::RateLimited),
        },
    ];
    let checks = rules::results(WORKSPACE, &dup_inputs);
    for rule in [ADMINS_2FA, SUPER_ADMIN_COUNT] {
        let check = checks
            .iter()
            .find(|c| c.collection().rule.id == rule.id)
            .unwrap();
        let err_obs: Vec<_> = check
            .observations()
            .iter()
            .filter(|obs| obs.key == format!("group-members-error-{GROUP_ADMINS}"))
            .collect();
        assert_eq!(err_obs.len(), 1, "{}", rule.id);
        assert_eq!(err_obs[0].label, "Rate limited", "{}", rule.id);
    }
    verify_all_portable(&dup_inputs);
}

fn owasp_ruleset_with_rule_overrides(expression: Option<&str>, override_rules: Value) -> Value {
    let mut rule = json!({
        "id": "rule-owasp-1",
        "action": "execute",
        "enabled": true,
        "action_parameters": {
            "id": CLOUDFLARE_OWASP_RULESET_ID,
            "overrides": {
                "rules": override_rules
            }
        }
    });
    if let Some(expr) = expression {
        rule["expression"] = json!(expr);
    }
    envelope(json!({
        "id": "ep-waf-owasp",
        "phase": "http_request_firewall_managed",
        "version": "1",
        "last_updated": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "rules": [rule]
    }))
}

#[tokio::test]
async fn owasp_scoring_rule_overrides_reject_log_skip_and_disabled_at_zone_and_account_scope() {
    let zone_waf_path = format!(
        "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );

    // 1. Zone-level OWASP Core Ruleset with scoring rule 6179ae15870a4bb7b2d480d4843b323c
    //    overridden to monitor-only `log` (plus extra Cloudflare fields like `score_threshold`),
    //    whitespace/case-variant `LOG`, `skip`, or `enabled: false` must fail.
    for (case, override_rules) in [
        (
            "log action",
            json!([{
                "id": CLOUDFLARE_OWASP_SCORING_RULE_ID,
                "action": "log",
                "score_threshold": 40
            }]),
        ),
        (
            "trimmed uppercase log action",
            json!([{
                "id": CLOUDFLARE_OWASP_SCORING_RULE_ID.to_ascii_uppercase(),
                "action": "  LOG  "
            }]),
        ),
        (
            "skip action",
            json!([{
                "id": CLOUDFLARE_OWASP_SCORING_RULE_ID,
                "action": "skip"
            }]),
        ),
        (
            "disabled scoring rule",
            json!([{
                "id": CLOUDFLARE_OWASP_SCORING_RULE_ID,
                "enabled": false,
                "action": "block"
            }]),
        ),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(owasp_ruleset_with_rule_overrides(
                Some("true"),
                override_rules,
            ))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Failed,
            "zone OWASP case '{case}' must fail"
        );
        let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
            .into_iter()
            .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
            .unwrap();
        assert!(
            waf_check
                .observations()
                .iter()
                .any(|obs| obs.detail.contains(CLOUDFLARE_OWASP_SCORING_RULE_ID)),
            "zone OWASP failure observation should name scoring rule for '{case}'"
        );
        verify_all_portable(&collected.receipt.inputs);
    }

    // 2. Zone-level OWASP Core Ruleset with scoring rule set to enforcing `managed_challenge`,
    //    with a different non-scoring rule disabled, or with `"rules": null` passes cleanly.
    for (case, override_rules) in [
        (
            "managed_challenge",
            json!([{
                "id": CLOUDFLARE_OWASP_SCORING_RULE_ID,
                "enabled": true,
                "action": "managed_challenge"
            }]),
        ),
        (
            "unrelated individual rule disabled",
            json!([{
                "id": "11111111111111111111111111111111",
                "enabled": false
            }]),
        ),
        ("null override rules list", Value::Null),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(owasp_ruleset_with_rule_overrides(
                Some("true"),
                override_rules,
            ))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Passed,
            "zone OWASP case '{case}' must pass"
        );
        verify_all_portable(&collected.receipt.inputs);
    }

    // 3. Enterprise account-level OWASP Core Ruleset also rejects monitor-only/disabled scoring
    //    rule overrides and accepts enforcing overrides.
    let account_waf_path = format!(
        "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );
    let seed_enterprise = |fake: &FakeCloudflare| {
        fake.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}"),
            vec![Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind Ent",
                "type": "enterprise",
                "settings": { "enforce_twofactor": true }
            })))],
        );
        fake.set(
            &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
            vec![Page::ok(paged_envelope(
                vec![zone_json(
                    ZONE_PROD_ID,
                    "northwind.example",
                    "enterprise",
                    "Enterprise Website",
                    false,
                )],
                1,
                50,
                1,
                1,
            ))],
        );
        fake.set(
            &zone_waf_path,
            vec![Page::cf_error(
                StatusCode::NOT_FOUND,
                10003,
                "could not find entrypoint ruleset",
            )],
        );
    };

    for (case, override_rules, expected) in [
        (
            "account OWASP log",
            json!([{ "id": CLOUDFLARE_OWASP_SCORING_RULE_ID, "action": "log" }]),
            Outcome::Failed,
        ),
        (
            "account OWASP disabled",
            json!([{ "id": CLOUDFLARE_OWASP_SCORING_RULE_ID, "enabled": false }]),
            Outcome::Failed,
        ),
        (
            "account OWASP managed_challenge",
            json!([{ "id": CLOUDFLARE_OWASP_SCORING_RULE_ID, "action": "managed_challenge" }]),
            Outcome::Passed,
        ),
    ] {
        let fake = FakeCloudflare::start().await;
        seed_enterprise(&fake);
        fake.set(
            &account_waf_path,
            vec![Page::ok(owasp_ruleset_with_rule_overrides(
                Some("cf.zone.plan eq \"ENT\""),
                override_rules,
            ))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id], expected,
            "enterprise account case '{case}'"
        );
        if expected == Outcome::Failed {
            let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
                .into_iter()
                .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
                .unwrap();
            assert!(
                waf_check
                    .observations()
                    .iter()
                    .any(|obs| obs.detail.contains(CLOUDFLARE_OWASP_SCORING_RULE_ID)),
                "account OWASP failure observation should name scoring rule for '{case}'"
            );
        }
        verify_all_portable(&collected.receipt.inputs);
    }
}

#[tokio::test]
async fn zone_waf_expression_requires_full_zone_scope_and_never_passes_ent_plan_on_pro_or_business()
{
    let zone_waf_path = format!(
        "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );

    // 1. Narrow subset expressions and Enterprise-only plan predicates on a Pro zone must fail.
    for (case, expr) in [
        (
            "uri path subset",
            "http.request.uri.path starts_with \"/admin\"",
        ),
        ("host subset", "http.host eq \"api.northwind.example\""),
        ("ENT plan predicate on Pro", "cf.zone.plan eq \"ENT\""),
        ("ne PRO predicate on Pro", "cf.zone.plan ne \"PRO\""),
        ("other zone name", "cf.zone.name eq \"other.example\""),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(waf_ruleset_json_with_expression(
                CLOUDFLARE_MANAGED_RULESET_ID,
                true,
                None,
                expr,
            ))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Failed,
            "Pro zone expression case '{case}' must fail"
        );
        if case == "uri path subset" {
            let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
                .into_iter()
                .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
                .unwrap();
            assert!(
                waf_check
                    .observations()
                    .iter()
                    .any(|obs| obs.detail.contains("subset")),
                "narrow zone expression failure should explain traffic subset scoping"
            );
        }
        verify_all_portable(&collected.receipt.inputs);
    }

    // 2. Business zone with `cf.zone.plan eq "ENT"` must also fail (never falsely pass).
    let fake = FakeCloudflare::start().await;
    fake.set(
        &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
        vec![Page::ok(paged_envelope(
            vec![zone_json(
                ZONE_PROD_ID,
                "northwind.example",
                "business",
                "Business Website",
                false,
            )],
            1,
            50,
            1,
            1,
        ))],
    );
    fake.set(
        &zone_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Full-zone expressions (`true`, `(true)`, `cf.zone.name eq "<zone>"`, blank, or omitted)
    //    pass cleanly.
    for (case, expr) in [
        ("true", Some("true")),
        ("parenthesized true", Some("(true)")),
        (
            "matching zone name",
            Some("cf.zone.name eq \"northwind.example\""),
        ),
        ("whitespace-only expression", Some("   ")),
        ("omitted expression", None),
    ] {
        let fake = FakeCloudflare::start().await;
        fake.set(
            &zone_waf_path,
            vec![Page::ok(owasp_ruleset_with_rule_overrides(expr, json!([])))],
        );
        let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
        assert_eq!(
            collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
            Outcome::Passed,
            "full-zone expression case '{case}' must pass"
        );
        verify_all_portable(&collected.receipt.inputs);
    }
}

#[tokio::test]
async fn enterprise_zone_with_non_enforcing_or_scoped_zone_waf_falls_back_to_account_waf() {
    let zone_waf_path = format!(
        "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );
    let account_waf_path = format!(
        "/client/v4/accounts/{ACCOUNT_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );

    let seed_enterprise = |fake: &FakeCloudflare| {
        fake.set(
            &format!("/client/v4/accounts/{ACCOUNT_ID}"),
            vec![Page::ok(envelope(json!({
                "id": ACCOUNT_ID,
                "name": "Northwind Ent",
                "type": "enterprise",
                "settings": { "enforce_twofactor": true }
            })))],
        );
        fake.set(
            &format!("/client/v4/zones?account.id={ACCOUNT_ID}&status=active&page=1&per_page=50"),
            vec![Page::ok(paged_envelope(
                vec![zone_json(
                    ZONE_PROD_ID,
                    "northwind.example",
                    "enterprise",
                    "Enterprise Website",
                    false,
                )],
                1,
                50,
                1,
                1,
            ))],
        );
    };

    // 1. Enterprise zone with log-only OWASP zone rule triggers account fallback and passes when
    //    account-level WAF enforces.
    let fake = FakeCloudflare::start().await;
    seed_enterprise(&fake);
    fake.set(
        &zone_waf_path,
        vec![Page::ok(owasp_ruleset_with_rule_overrides(
            Some("true"),
            json!([{ "id": CLOUDFLARE_OWASP_SCORING_RULE_ID, "action": "log" }]),
        ))],
    );
    fake.set(
        &account_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert!(collected.receipt.inputs.needs_account_waf_fallback());
    assert_eq!(fake.hits(&account_waf_path), 1);
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 2. Enterprise zone with narrowly scoped zone rule also triggers account fallback and passes
    //    when account-level WAF enforces.
    let fake = FakeCloudflare::start().await;
    seed_enterprise(&fake);
    fake.set(
        &zone_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "http.request.uri.path starts_with \"/admin\"",
        ))],
    );
    fake.set(
        &account_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "cf.zone.plan eq \"ENT\"",
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert!(collected.receipt.inputs.needs_account_waf_fallback());
    assert_eq!(fake.hits(&account_waf_path), 1);
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );
    verify_all_portable(&collected.receipt.inputs);

    // 3. Same narrowly scoped Enterprise zone rule with no account-level WAF fails cleanly.
    fake.set(
        &account_waf_path,
        vec![Page::cf_error(
            StatusCode::NOT_FOUND,
            10003,
            "could not find entrypoint ruleset",
        )],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    let waf_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    assert!(
        waf_check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("subset")),
        "Enterprise narrow zone expression failure should explain traffic subset scoping"
    );
    verify_all_portable(&collected.receipt.inputs);
}

#[tokio::test]
async fn waf_v2_version_bump_preserves_v1_receipt_replay_and_v1_v2_portable_bundles() {
    assert_eq!(
        WAF_MANAGED_RULES_ENABLED.version,
        "cloudflare-waf-managed-rules-enabled@2"
    );
    assert_eq!(
        WAF_MANAGED_RULES_ENABLED_V1.version,
        "cloudflare-waf-managed-rules-enabled@1"
    );
    assert_eq!(V1_RULES, [WAF_MANAGED_RULES_ENABLED_V1]);
    assert_eq!(CATALOG[9].rule, WAF_MANAGED_RULES_ENABLED);
    assert_eq!(CATALOG[9].versions.len(), 2);
    assert_eq!(
        CATALOG[9].versions[0].version,
        WAF_MANAGED_RULES_ENABLED.version
    );
    assert_eq!(
        CATALOG[9].versions[1].version,
        WAF_MANAGED_RULES_ENABLED_V1.version
    );
    assert_eq!(RECEIPT_VERSION, "cloudflare-receipt@2");
    assert_eq!(RECEIPT_VERSION_V1, "cloudflare-receipt@1");

    let zone_waf_path = format!(
        "/client/v4/zones/{ZONE_PROD_ID}/rulesets/phases/http_request_firewall_managed/entrypoint"
    );

    // 1. Stored historical `cloudflare-receipt@1` JSON (without `overrideRules`) with a narrow
    //    zone expression replays as Passed under `@1`, while `@2` evaluates it as Failed.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &zone_waf_path,
        vec![Page::ok(waf_ruleset_json_with_expression(
            CLOUDFLARE_MANAGED_RULESET_ID,
            true,
            None,
            "http.request.uri.path starts_with \"/admin\"",
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(collected.receipt.receipt_version, RECEIPT_VERSION);
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );

    let mut v1_json = serde_json::to_value(&collected.receipt).unwrap();
    v1_json["receiptVersion"] = json!(RECEIPT_VERSION_V1);
    assert!(
        v1_json["inputs"]["zones"][0]["wafRuleset"]["rules"][0]
            .as_object_mut()
            .unwrap()
            .remove("overrideRules")
            .is_some()
    );
    let v1_receipt: Receipt = serde_json::from_value(v1_json).unwrap();
    let v1_replayed = v1_receipt.replay().expect("v1 receipt must replay");
    assert_eq!(v1_replayed[WAF_MANAGED_RULES_ENABLED.id], Outcome::Passed);
    let v2_replayed = collected.receipt.replay().expect("v2 receipt must replay");
    assert_eq!(v2_replayed[WAF_MANAGED_RULES_ENABLED.id], Outcome::Failed);

    let mut unknown = v1_receipt.clone();
    unknown.receipt_version = "cloudflare-receipt@99".to_owned();
    assert_eq!(unknown.replay(), None);

    // 2. Historical `cloudflare-receipt@1` replay for OWASP scoring-rule log override preserves
    //    `@1` Passed outcome, while `@2` fails; both `@1` and `@2` portable bundles replay cleanly.
    let fake = FakeCloudflare::start().await;
    fake.set(
        &zone_waf_path,
        vec![Page::ok(owasp_ruleset_with_rule_overrides(
            Some("true"),
            json!([{ "id": CLOUDFLARE_OWASP_SCORING_RULE_ID, "action": "log" }]),
        ))],
    );
    let collected = collect_with(&fake, &configured_settings(), Some(&clean_roster())).await;
    assert_eq!(
        collected.receipt.outcomes[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Failed
    );
    let mut v1_owasp = collected.receipt.clone();
    v1_owasp.receipt_version = RECEIPT_VERSION_V1.to_owned();
    assert_eq!(
        v1_owasp.replay().unwrap()[WAF_MANAGED_RULES_ENABLED.id],
        Outcome::Passed
    );

    let replayable_rules = || RULES.into_iter().chain(V1_RULES);
    let v1_check = rules::check_waf_managed_rules_enabled_v1(WORKSPACE, &collected.receipt.inputs);
    let v1_bundle = portable::export(WORKSPACE, &v1_check).unwrap();
    assert_eq!(
        v1_bundle.record["rule"]["version"],
        WAF_MANAGED_RULES_ENABLED_V1.version
    );
    let v1_bytes = serde_json::to_vec(&v1_bundle).unwrap();
    let v1_digest = digest(&v1_bytes);
    let v1_verified = portable::verify_judged(
        &v1_bytes[..],
        &v1_digest,
        replayable_rules(),
        &rules::JUDGES,
    )
    .unwrap();
    assert_eq!(v1_verified.outcome, Outcome::Passed.contract());
    assert!(
        portable::verify_judged(&v1_bytes[..], &v1_digest, RULES, &rules::JUDGES).is_err(),
        "@1 bundle requires V1_RULES for offline replay"
    );

    let v2_check = rules::results(WORKSPACE, &collected.receipt.inputs)
        .into_iter()
        .find(|c| c.collection().rule.id == WAF_MANAGED_RULES_ENABLED.id)
        .unwrap();
    let v2_bundle = portable::export(WORKSPACE, &v2_check).unwrap();
    assert_eq!(
        v2_bundle.record["rule"]["version"],
        WAF_MANAGED_RULES_ENABLED.version
    );
    let v2_bytes = serde_json::to_vec(&v2_bundle).unwrap();
    let v2_digest = digest(&v2_bytes);
    let v2_verified = portable::verify_judged(
        &v2_bytes[..],
        &v2_digest,
        replayable_rules(),
        &rules::JUDGES,
    )
    .unwrap();
    assert_eq!(v2_verified.outcome, Outcome::Failed.contract());
}
