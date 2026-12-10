//! Unit and synthetic HTTP tests for the CrowdStrike Falcon connector (`IAN-224`).
//! No test calls a live CrowdStrike Falcon API.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_google_workspace::{BACKOFF_DOUBLINGS, portable::digest};
use serde_json::json;

use super::{
    Config, Failure,
    client::{ClientSecret, PAGE_LIMIT, retry_after},
    observe,
    rules::{
        self, EXCLUDED_SERIAL_NUMBERS, EXCLUDED_SERIALS_PARAMETER, HOSTS_SCOPE, Inputs,
        JudgedInputs, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_PARAMETER, MAX_DAYS_SINCE_LAST_SEEN,
        MAX_WITHOUT_SERIAL_PARAMETER, MatchedBy, Outcome, PARAMETERS, Parameters, Receipt,
        SourceError, Standing, assess,
    },
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, COVERED, EXCLUDED, FakeFalcon, HOSTS_FIRST_PAGE,
        NO_SERIAL, PHONE, Page, STALE, UNMATCHED, complete_roster, host, hosts_page,
        incomplete_roster, northwind_roster, roster_device, secret_file, secret_file_with,
        settings_with, unset_settings,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Provider, RuleIdentity, health::HealthState, portable,
    },
    device_roster::{Platform, Recorded},
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";
const FAST_BACKOFF: Duration = Duration::from_millis(1);

async fn run_fixture(
    fake: &FakeFalcon,
    roster: Option<Recorded>,
    settings: &Settings,
) -> super::Collected {
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    observe(&config, roster, settings, super::deadline()).await
}

fn standings_by_id(receipt: &Receipt) -> BTreeMap<String, Standing> {
    receipt
        .assessment
        .computers
        .iter()
        .map(|computer| (computer.device_id.clone(), computer.standing))
        .collect()
}

fn verify_portable(
    config: &Config,
    collected: &super::Collected,
) -> (portable::Bundle, portable::Verification) {
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, check.outcome());
    (bundle, verified)
}

fn exported_for(rule: RuleIdentity, document: serde_json::Value) -> portable::Bundle {
    let mut canonical = document.clone();
    canonical.sort_all_objects();
    let expected = digest(&serde_json::to_vec(&canonical).unwrap());
    let hex = expected.strip_prefix("sha256:").unwrap();
    portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{hex}", rule.check_prefix),
        record: document,
    }
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let values: Vec<(String, String)> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    move |key| {
        values
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[tokio::test]
async fn all_computers_matched_and_recent_passes() {
    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(now);
    let roster = northwind_roster(now);
    let settings = settings_with(Some(7), Some(1), Some(vec!["sn-loaner-05"]));

    let collected = run_fixture(&fake, Some(roster), &settings).await;
    let receipt = &collected.receipt;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.health.reason, None);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
    assert!(receipt.assessment.coverage_reasons.is_empty());
    assert_eq!(receipt.assessment.in_scope, 4);
    assert_eq!(receipt.assessment.covered, 4);
    assert_eq!(receipt.assessment.stale, 0);
    assert_eq!(receipt.assessment.unmatched, 0);
    assert_eq!(receipt.assessment.undecided, 0);
    assert_eq!(receipt.assessment.excluded, 1);
    assert_eq!(receipt.assessment.without_serial, 1);
    assert!(receipt.assessment.unmatched_computers.is_empty());
    assert!(receipt.assessment.unmatched_hosts.is_empty());

    let map = standings_by_id(receipt);
    assert_eq!(map[COVERED], Standing::Covered);
    assert_eq!(map[STALE], Standing::Covered);
    assert_eq!(map[UNMATCHED], Standing::Covered);
    assert_eq!(map[NO_SERIAL], Standing::Covered);
    assert_eq!(map[EXCLUDED], Standing::Excluded);
    assert_eq!(map[PHONE], Standing::OutOfScope);

    let no_serial_entry = receipt
        .assessment
        .computers
        .iter()
        .find(|computer| computer.device_id == NO_SERIAL)
        .unwrap();
    assert_eq!(no_serial_entry.matched_by, Some(MatchedBy::Hostname));
    assert_eq!(
        no_serial_entry.matched_falcon_device_id.as_deref(),
        Some("aid-noserial-4")
    );
}

#[test]
fn last_seen_boundary_and_forward_clock_skew_are_accepted() {
    let observed = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let roster = complete_roster(
        Provider::Rippling,
        observed,
        vec![
            roster_device("d-exact", Some("SN-EXACT"), None, Platform::Macos),
            roster_device("d-skew", Some("SN-SKEW"), None, Platform::Windows),
        ],
    );
    let make_host = |id: &str, serial: &str, last_seen| rules::Host {
        device_id: id.to_owned(),
        serial_number: Some(serial.to_owned()),
        hostname: None,
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(last_seen),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };
    let inputs = Inputs {
        observed_at: observed,
        roster: Some(roster),
        hosts: vec![
            make_host("aid-exact", "SN-EXACT", observed - ChronoDuration::days(7)),
            make_host("aid-skew", "SN-SKEW", observed + ChronoDuration::minutes(2)),
        ],
        ..Inputs::empty(observed)
    };
    let settings = settings_with(Some(7), None, Some(vec![]));
    let assessment = assess(&inputs, &settings);
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.covered, 2);

    // One second past the 7-day window fails as stale.
    let mut past = inputs;
    past.hosts[0].last_seen = Some(observed - ChronoDuration::days(7) - ChronoDuration::seconds(1));
    let stale_assessment = assess(&past, &settings);
    assert_eq!(stale_assessment.outcome, Outcome::Failed);
    assert_eq!(stale_assessment.stale, 1);
}

#[tokio::test]
async fn northwind_mixed_fleet_gives_stated_standings_and_unmatched_lists_on_both_sides() {
    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_northwind(now);
    let roster = northwind_roster(now);
    let settings = settings_with(Some(7), Some(1), Some(vec!["SN-LOANER-05"]));

    let collected = run_fixture(&fake, Some(roster), &settings).await;
    let receipt = &collected.receipt;

    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
    assert_eq!(
        standings_by_id(receipt),
        BTreeMap::from([
            (COVERED.to_owned(), Standing::Covered),
            (STALE.to_owned(), Standing::Stale),
            (UNMATCHED.to_owned(), Standing::Unmatched),
            (NO_SERIAL.to_owned(), Standing::Covered),
            (EXCLUDED.to_owned(), Standing::Excluded),
            (PHONE.to_owned(), Standing::OutOfScope),
        ])
    );
    assert_eq!(receipt.assessment.in_scope, 4);
    assert_eq!(receipt.assessment.covered, 2);
    assert_eq!(receipt.assessment.stale, 1);
    assert_eq!(receipt.assessment.unmatched, 1);
    assert_eq!(receipt.assessment.excluded, 1);
    assert_eq!(receipt.assessment.unmatched_computers, [UNMATCHED]);
    assert_eq!(receipt.assessment.unmatched_hosts.len(), 1);
    assert_eq!(
        receipt.assessment.unmatched_hosts[0].device_id,
        "aid-extra-99"
    );
}

#[tokio::test]
async fn unmatched_computer_and_empty_falcon_tenant_fail() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device(COVERED, Some("SN-1"), Some("a.example"), Platform::Macos),
            roster_device(UNMATCHED, Some("SN-2"), Some("b.example"), Platform::Linux),
        ],
    );
    let settings = settings_with(Some(7), None, Some(vec![]));

    // One computer matched, one with no Falcon host -> Failed.
    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-1"),
                Some("a.example"),
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.unmatched, 1);
    assert_eq!(
        collected.receipt.assessment.unmatched_computers,
        [UNMATCHED]
    );

    // Clean empty tenant (`total: Some(0)`, `resources: []`) with in-scope computers -> Failed.
    let empty_fake = FakeFalcon::start().await;
    empty_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            Vec::new(),
            None,
            None,
            Some(0),
            Vec::new(),
        ))],
    );
    let empty_collected = run_fixture(&empty_fake, Some(roster), &settings).await;
    assert_eq!(empty_collected.receipt.inputs.hosts_error, None);
    assert_eq!(empty_collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        empty_collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(empty_collected.receipt.assessment.unmatched, 2);
}

#[tokio::test]
async fn stale_host_alone_fails() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device(COVERED, Some("SN-1"), None, Platform::Macos),
            roster_device(STALE, Some("SN-2"), None, Platform::Windows),
        ],
    );
    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-1",
                    Some("SN-1"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
                host(
                    "aid-2",
                    Some("SN-2"),
                    None,
                    Some(now - ChronoDuration::days(15)),
                ),
            ],
            None,
            None,
            Some(2),
            Vec::new(),
        ))],
    );
    let settings = settings_with(Some(7), None, Some(vec![]));
    let collected = run_fixture(&fake, Some(roster), &settings).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.covered, 1);
    assert_eq!(collected.receipt.assessment.stale, 1);
    assert_eq!(standings_by_id(&collected.receipt)[STALE], Standing::Stale);
}

#[tokio::test]
async fn missing_serial_limit_unset_over_limit_min_gt_zero_and_hostname_fallback() {
    let now = Utc::now();
    let roster_with_missing = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device(COVERED, Some("SN-1"), Some("c1.example"), Platform::Macos),
            roster_device(NO_SERIAL, None, Some("ns1.example"), Platform::Macos),
        ],
    );
    let fake = FakeFalcon::start().await;
    fake.serve_extra_endpoints_empty();
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-1",
                    Some("SN-1"),
                    Some("c1.example"),
                    Some(now - ChronoDuration::hours(1)),
                ),
                host(
                    "aid-2",
                    Some("SN-ONLY-IN-FALCON"),
                    Some("NS1.EXAMPLE."),
                    Some(now - ChronoDuration::hours(1)),
                ),
            ],
            None,
            None,
            Some(2),
            Vec::new(),
        ))],
    );

    // Unset maxComputersWithoutSerial when without_serial == 1 -> InsufficientEvidence naming it.
    let unset_limit = settings_with(Some(7), None, Some(vec![]));
    let collected = run_fixture(&fake, Some(roster_with_missing.clone()), &unset_limit).await;
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.missing_parameters,
        [MAX_WITHOUT_SERIAL_PARAMETER]
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !collected
            .receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    let (_unset_dir, unset_file) = secret_file();
    let unset_cfg = Config::fixture(WORKSPACE, fake.origin.clone(), CLIENT_ID, unset_file);
    let unset_check = rules::result(
        WORKSPACE,
        unset_cfg.base_url(),
        &unset_cfg.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        unset_check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_check.blocking_settings(),
        [MAX_COMPUTERS_WITHOUT_SERIAL.key]
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(super::run_complete(&collected, &unset_check));
    verify_portable(&unset_cfg, &collected);

    // Limit 0 exceeded when without_serial == 1 -> InsufficientEvidence with explicit observation.
    let zero_limit = settings_with(Some(7), Some(0), Some(vec![]));
    let over_collected = run_fixture(&fake, Some(roster_with_missing.clone()), &zero_limit).await;
    assert_eq!(
        over_collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    let (_dir, file) = secret_file();
    let cfg = Config::fixture(WORKSPACE, fake.origin.clone(), CLIENT_ID, file);
    let over_check = rules::result(
        WORKSPACE,
        cfg.base_url(),
        &cfg.target_name(),
        &over_collected.receipt.inputs,
        &over_collected.receipt.assessment,
        &over_collected.settings,
        over_collected.started_at,
    );
    assert!(
        over_check
            .observations()
            .iter()
            .any(|obs| obs.key == "computers-without-serial-limit")
    );
    verify_portable(&cfg, &over_collected);

    let all_have_serial = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device(
            COVERED,
            Some("SN-1"),
            Some("c1.example"),
            Platform::Macos,
        )],
    );
    // Limit 0 with without_serial == 0 -> Passed and replays offline.
    let zero_passes_when_none =
        run_fixture(&fake, Some(all_have_serial.clone()), &zero_limit).await;
    assert_eq!(
        zero_passes_when_none.receipt.assessment.outcome,
        Outcome::Passed
    );
    verify_portable(&cfg, &zero_passes_when_none);

    // Unset maxComputersWithoutSerial with without_serial == 0 passes (unset invariance).
    let zero_unset = run_fixture(&fake, Some(all_have_serial), &unset_limit).await;
    assert_eq!(zero_unset.receipt.assessment.outcome, Outcome::Passed);
    assert!(zero_unset.receipt.assessment.missing_parameters.is_empty());
    assert_eq!(
        zero_unset.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert!(zero_unset.receipt.assessment.coverage_reasons.is_empty());

    // Limit 1 with without_serial == 1 and exact hostname fallback -> Passed and replays offline.
    let within_limit = settings_with(Some(7), Some(1), Some(vec![]));
    let passed = run_fixture(&fake, Some(roster_with_missing), &within_limit).await;
    assert_eq!(passed.receipt.assessment.outcome, Outcome::Passed);
    verify_portable(&cfg, &passed);

    // Computer with neither serial nor hostname -> Standing::NoMatchKey -> InsufficientEvidence.
    let no_key_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d-nokey", None, None, Platform::Linux)],
    );
    let no_key = run_fixture(&fake, Some(no_key_roster), &within_limit).await;
    assert_eq!(
        no_key.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        standings_by_id(&no_key.receipt)["d-nokey"],
        Standing::NoMatchKey
    );
}

#[test]
fn hostname_fallback_is_exact_and_refuses_serial_conflicts_and_claimed_hosts() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            // Short hostname must NOT fuzzy-match FQDN host.
            roster_device("d-short", None, Some("laptop-01"), Platform::Macos),
            // Serial mismatch must NOT fall back to a host carrying a different serial.
            roster_device(
                "d-conflict",
                Some("SN-COMP-A"),
                Some("shared-name.example"),
                Platform::Windows,
            ),
            // Uniquely claims aid-claimed by serial.
            roster_device(
                "d-owner",
                Some("SN-CLAIMED"),
                Some("owner.example"),
                Platform::Macos,
            ),
            // Must NOT steal aid-claimed via hostname fallback.
            roster_device("d-thief", None, Some("owner.example"), Platform::Macos),
        ],
    );
    let make_host = |id: &str, serial: Option<&str>, hostname: Option<&str>| rules::Host {
        device_id: id.to_owned(),
        serial_number: serial.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(now - ChronoDuration::hours(1)),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };
    let inputs = Inputs {
        roster: Some(roster),
        hosts: vec![
            make_host("aid-fqdn", None, Some("laptop-01.corp.example")),
            make_host(
                "aid-different-serial",
                Some("SN-HOST-B"),
                Some("shared-name.example"),
            ),
            make_host("aid-claimed", Some("SN-CLAIMED"), Some("owner.example")),
        ],
        ..Inputs::empty(now)
    };
    let settings = settings_with(Some(7), Some(5), Some(vec![]));
    let assessment = assess(&inputs, &settings);
    let standings: BTreeMap<String, Standing> = assessment
        .computers
        .iter()
        .map(|c| (c.device_id.clone(), c.standing))
        .collect();
    assert_eq!(standings["d-owner"], Standing::Covered);
    assert_eq!(standings["d-short"], Standing::Unmatched);
    assert_eq!(standings["d-conflict"], Standing::Unmatched);
    assert_eq!(standings["d-thief"], Standing::Unmatched);
    assert_eq!(assessment.outcome, Outcome::Failed);
}

#[test]
fn ambiguous_serial_hostname_and_cross_computer_collisions_stay_undecided() {
    let now = Utc::now();
    let make_host = |id: &str, serial: Option<&str>, hostname: Option<&str>| rules::Host {
        device_id: id.to_owned(),
        serial_number: serial.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(now - ChronoDuration::hours(1)),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };
    let settings = settings_with(Some(7), Some(5), Some(vec![]));

    // 1. Multiple Falcon hosts share one serial number.
    let dup_serial = assess(
        &Inputs {
            roster: Some(complete_roster(
                Provider::Rippling,
                now,
                vec![roster_device(
                    "d1",
                    Some("SN-DUP"),
                    Some("h1"),
                    Platform::Macos,
                )],
            )),
            hosts: vec![
                make_host("aid-a", Some("SN-DUP"), Some("h1")),
                make_host("aid-b", Some("SN-DUP"), Some("h2")),
            ],
            ..Inputs::empty(now)
        },
        &settings,
    );
    assert_eq!(dup_serial.outcome, Outcome::InsufficientEvidence);
    assert_eq!(dup_serial.computers[0].standing, Standing::Ambiguous);

    // 2. Multiple Falcon hosts share one hostname on fallback.
    let dup_host = assess(
        &Inputs {
            roster: Some(complete_roster(
                Provider::Rippling,
                now,
                vec![roster_device(
                    "d1",
                    None,
                    Some("shared.example"),
                    Platform::Linux,
                )],
            )),
            hosts: vec![
                make_host("aid-a", None, Some("shared.example")),
                make_host("aid-b", None, Some("shared.example")),
            ],
            ..Inputs::empty(now)
        },
        &settings,
    );
    assert_eq!(dup_host.outcome, Outcome::InsufficientEvidence);
    assert_eq!(dup_host.computers[0].standing, Standing::Ambiguous);

    // 3. Two distinct roster computers resolve to the same Falcon device_id.
    let collision = assess(
        &Inputs {
            roster: Some(complete_roster(
                Provider::Rippling,
                now,
                vec![
                    roster_device("d1", Some("SN-SAME"), None, Platform::Macos),
                    roster_device("d2", Some("SN-SAME"), None, Platform::Macos),
                ],
            )),
            hosts: vec![make_host("aid-single", Some("SN-SAME"), None)],
            ..Inputs::empty(now)
        },
        &settings,
    );
    assert_eq!(collision.outcome, Outcome::InsufficientEvidence);
    assert!(
        collision
            .computers
            .iter()
            .all(|computer| computer.standing == Standing::Ambiguous)
    );
}

#[test]
fn mobile_platforms_are_out_of_scope_and_other_platform_is_undecided() {
    let now = Utc::now();
    let settings = settings_with(Some(7), None, Some(vec![]));
    let mobile_only = assess(
        &Inputs {
            roster: Some(complete_roster(
                Provider::Rippling,
                now,
                vec![
                    roster_device("m1", Some("SN-IOS"), None, Platform::Ios),
                    roster_device("m2", Some("SN-IPAD"), None, Platform::Ipados),
                    roster_device("m3", Some("SN-AND"), None, Platform::Android),
                    roster_device("m4", Some("SN-CHR"), None, Platform::Chromeos),
                ],
            )),
            ..Inputs::empty(now)
        },
        &settings,
    );
    assert_eq!(mobile_only.in_scope, 0);
    assert_eq!(mobile_only.outcome, Outcome::InsufficientEvidence);
    assert!(
        mobile_only
            .computers
            .iter()
            .all(|computer| computer.standing == Standing::OutOfScope)
    );

    let with_other = assess(
        &Inputs {
            roster: Some(complete_roster(
                Provider::Rippling,
                now,
                vec![
                    roster_device("c1", Some("SN-1"), None, Platform::Macos),
                    roster_device("u1", Some("SN-OTHER"), None, Platform::Other),
                ],
            )),
            hosts: vec![rules::Host {
                device_id: "aid-1".to_owned(),
                serial_number: Some("SN-1".to_owned()),
                hostname: None,
                platform_name: Some("Mac".to_owned()),
                os_version: None,
                agent_version: Some("7.18.0".to_owned()),
                last_seen: Some(now - ChronoDuration::hours(1)),
                status: Some("normal".to_owned()),
                reduced_functionality_mode: Some("no".to_owned()),
                product_type_desc: None,
                groups: Vec::new(),
                tags: Vec::new(),
                sensor_update_policy: None,
                internet_exposure: None,
            }],
            ..Inputs::empty(now)
        },
        &settings,
    );
    assert_eq!(with_other.outcome, Outcome::InsufficientEvidence);
    assert_eq!(with_other.in_scope, 2);
    assert_eq!(with_other.undecided, 1);
    let other_standing = with_other
        .computers
        .iter()
        .find(|computer| computer.device_id == "u1")
        .unwrap()
        .standing;
    assert_eq!(other_standing, Standing::PlatformUnknown);
}

#[test]
fn excluded_serial_numbers_unset_invariance_none_and_operator_list() {
    let now = Utc::now();
    let covered_host = rules::Host {
        device_id: "aid-1".to_owned(),
        serial_number: Some("SN-1".to_owned()),
        hostname: None,
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(now - ChronoDuration::hours(1)),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };

    // 1. All covered + excludedSerialNumbers Unset -> Passed.
    let all_covered_inputs = Inputs {
        roster: Some(complete_roster(
            Provider::Rippling,
            now,
            vec![roster_device("c1", Some("SN-1"), None, Platform::Macos)],
        )),
        hosts: vec![covered_host.clone()],
        ..Inputs::empty(now)
    };
    let unset_exclusions = settings_with(Some(7), None, None);
    let res = assess(&all_covered_inputs, &unset_exclusions);
    assert_eq!(res.outcome, Outcome::Passed);
    assert!(res.missing_parameters.is_empty());
    assert_eq!(res.coverage, CoverageState::Complete);
    assert!(res.coverage_reasons.is_empty());

    // 2. Failing computer WITH serial + Unset -> InsufficientEvidence naming excludedSerialNumbers.
    let failing_with_serial = Inputs {
        roster: Some(complete_roster(
            Provider::Rippling,
            now,
            vec![
                roster_device("c1", Some("SN-1"), None, Platform::Macos),
                roster_device("c2", Some("SN-EXEMPT"), None, Platform::Windows),
            ],
        )),
        hosts: vec![covered_host.clone()],
        ..Inputs::empty(now)
    };
    let waiting = assess(&failing_with_serial, &unset_exclusions);
    assert_eq!(waiting.outcome, Outcome::InsufficientEvidence);
    assert_eq!(waiting.missing_parameters, [EXCLUDED_SERIALS_PARAMETER]);
    assert_eq!(waiting.coverage, CoverageState::Partial);
    assert_eq!(waiting.coverage_reasons, [CoverageReason::SettingNotSet]);
    assert!(
        !waiting
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    let waiting_check = rules::result(
        WORKSPACE,
        "https://api.crowdstrike.com",
        "CrowdStrike Falcon (us-1)",
        &failing_with_serial,
        &waiting,
        &unset_exclusions,
        now,
    );
    assert_eq!(
        waiting_check.blocking_settings(),
        [EXCLUDED_SERIAL_NUMBERS.key]
    );
    let waiting_verified = portable::export(WORKSPACE, &waiting_check)
        .unwrap()
        .replay_judged([rules::RULE], &[rules::JUDGE])
        .unwrap();
    assert_eq!(
        waiting_verified.outcome,
        Outcome::InsufficientEvidence.contract()
    );

    // Confirming empty list (State::None) turns it into Failed.
    let confirmed_none = settings_with(Some(7), None, Some(vec![]));
    let failed_none = assess(&failing_with_serial, &confirmed_none);
    assert_eq!(failed_none.outcome, Outcome::Failed);
    assert_eq!(failed_none.coverage, CoverageState::Complete);
    assert!(failed_none.coverage_reasons.is_empty());

    // Excluding SN-EXEMPT case-insensitively turns it into Passed.
    let excluded = settings_with(Some(7), None, Some(vec!["sn-exempt"]));
    let passed = assess(&failing_with_serial, &excluded);
    assert_eq!(passed.outcome, Outcome::Passed);
    assert_eq!(passed.excluded, 1);

    // 3. Failing computer WITHOUT serial + Unset -> Failed (cannot be excluded by serial).
    let failing_without_serial = Inputs {
        roster: Some(complete_roster(
            Provider::Rippling,
            now,
            vec![roster_device(
                "c-nosn",
                None,
                Some("ghost.example"),
                Platform::Linux,
            )],
        )),
        ..Inputs::empty(now)
    };
    let unset_exclusions_allow_missing = settings_with(Some(7), Some(1), None);
    let failed = assess(&failing_without_serial, &unset_exclusions_allow_missing);
    assert_eq!(failed.outcome, Outcome::Failed);
    assert!(failed.missing_parameters.is_empty());
    assert_eq!(failed.coverage, CoverageState::Complete);
    assert!(failed.coverage_reasons.is_empty());
    let failed_check = rules::result(
        WORKSPACE,
        "https://api.crowdstrike.com",
        "CrowdStrike Falcon (us-1)",
        &failing_without_serial,
        &failed,
        &unset_exclusions_allow_missing,
        now,
    );
    assert!(failed_check.collection().coverage.reasons().is_empty());
    assert!(failed_check.blocking_settings().is_empty());
}

#[test]
fn all_three_parameters_have_no_default_and_unset_window_names_parameter() {
    assert_eq!(PARAMETERS.parameters.len(), 3);
    for parameter in PARAMETERS.parameters {
        assert!(
            parameter.default.is_none(),
            "parameter {} must have no default",
            parameter.key
        );
    }
    let unset = unset_settings();
    assert!(unset.conforms(PARAMETERS.parameters));
    assert_eq!(
        Parameters::from_settings(&unset),
        Parameters {
            max_days_since_last_seen: None,
            max_computers_without_serial: None,
            excluded_serial_numbers: None,
        }
    );

    let now = Utc::now();
    let inputs = Inputs {
        roster: Some(complete_roster(
            Provider::Rippling,
            now,
            vec![roster_device("c1", Some("SN-1"), None, Platform::Macos)],
        )),
        hosts: vec![rules::Host {
            device_id: "aid-1".to_owned(),
            serial_number: Some("SN-1".to_owned()),
            hostname: None,
            platform_name: Some("Mac".to_owned()),
            os_version: None,
            agent_version: Some("7.18.0".to_owned()),
            last_seen: Some(now - ChronoDuration::hours(1)),
            status: Some("normal".to_owned()),
            reduced_functionality_mode: Some("no".to_owned()),
            product_type_desc: None,
            groups: Vec::new(),
            tags: Vec::new(),
            sensor_update_policy: None,
            internet_exposure: None,
        }],
        ..Inputs::empty(now)
    };
    let assessment = assess(&inputs, &unset);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.missing_parameters, [MAX_DAYS_PARAMETER]);
    assert_eq!(assessment.coverage, CoverageState::Partial);
    assert_eq!(assessment.coverage_reasons, [CoverageReason::SettingNotSet]);
    assert!(
        !assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(assessment.computers[0].standing, Standing::NotDecided);
    let check = rules::result(
        WORKSPACE,
        "https://api.crowdstrike.com",
        "CrowdStrike Falcon (us-1)",
        &inputs,
        &assessment,
        &unset,
        now,
    );
    assert_eq!(check.blocking_settings(), [MAX_DAYS_SINCE_LAST_SEEN.key]);
    assert!(check.collection().coverage.complete_for_connection());
    let verified = portable::export(WORKSPACE, &check)
        .unwrap()
        .replay_judged([rules::RULE], &[rules::JUDGE])
        .unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence.contract());
}

#[tokio::test]
async fn missing_and_incomplete_device_rosters_are_insufficient_with_verified_falcon_health() {
    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(now);
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    // 1. Missing device roster (`None`).
    let missing = observe(&config, None, &settings, super::deadline()).await;
    assert_eq!(missing.failure, None);
    assert_eq!(missing.health.state, HealthState::Verified);
    assert_eq!(missing.health.reason, None);
    assert_eq!(
        missing.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(missing.receipt.assessment.coverage, CoverageState::Unknown);
    assert_eq!(
        missing.receipt.assessment.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    verify_portable(&config, &missing);

    // 2. Incomplete device roster (`complete: false`).
    let incomplete = observe(
        &config,
        Some(incomplete_roster(Provider::Rippling, now)),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(incomplete.health.state, HealthState::Verified);
    assert_eq!(incomplete.health.reason, None);
    assert_eq!(
        incomplete.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        incomplete.receipt.assessment.roster_source.as_deref(),
        Some("Rippling")
    );
    assert!(!incomplete.receipt.assessment.roster_complete);
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &incomplete.receipt.inputs,
        &incomplete.receipt.assessment,
        &incomplete.settings,
        incomplete.started_at,
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("Rippling") && obs.detail.contains("incomplete"))
    );
    assert!(!super::run_complete(&incomplete, &check));
    verify_portable(&config, &incomplete);
}

#[tokio::test]
async fn missing_hosts_read_scope_names_hosts_read_and_degrades_health() {
    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.deny_hosts_scope();
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(collected.receipt.inputs.missing_scopes, [HOSTS_SCOPE]);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(HOSTS_SCOPE))
    );
    verify_portable(&config, &collected);

    // Token endpoint returning 403 mentioning scope also maps to ScopeDenied naming Hosts: READ.
    let scope_token_fake = FakeFalcon::start().await;
    scope_token_fake.set_token_pages(vec![Page::json_status(
        StatusCode::FORBIDDEN,
        json!({"error": "invalid_scope", "error_description": "missing Hosts: READ scope"}),
    )]);
    let collected = run_fixture(&scope_token_fake, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.receipt.inputs.missing_scopes, [HOSTS_SCOPE]);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
}

#[tokio::test]
async fn expired_client_and_unreadable_secret_revoke_health_with_reason_none() {
    let now = Utc::now();
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    // 1. 401 on /oauth2/token -> TokenRefused, HealthState::Revoked, reason: None.
    let fake = FakeFalcon::start().await;
    fake.refuse_client();
    let collected = run_fixture(&fake, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake.hits(HOSTS_FIRST_PAGE), 0);

    // 2. 400 invalid_client on /oauth2/token -> TokenRefused, HealthState::Revoked, reason: None.
    let bad_client = FakeFalcon::start().await;
    bad_client.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({"error": "invalid_client", "error_description": "client secret expired"}),
    )]);
    let collected = run_fixture(&bad_client, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);

    // 3. 401 on GET /devices/combined/devices/v1 -> Authentication, Revoked, reason: None.
    let expired_bearer = FakeFalcon::start().await;
    expired_bearer.set(
        HOSTS_FIRST_PAGE,
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    let collected = run_fixture(&expired_bearer, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);

    // 4. Unreadable secret file -> SecretUnreadable, Revoked, reason: None, zero HTTP calls.
    let missing_file_fake = FakeFalcon::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = Config::fixture(
        WORKSPACE,
        missing_file_fake.origin.clone(),
        CLIENT_ID,
        dir.path().join("does-not-exist"),
    );
    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(missing_file_fake.token_hits(), 0);
    verify_portable(&config, &collected);
}

#[tokio::test]
async fn transient_token_and_api_errors_degrade_health_without_revoking() {
    let now = Utc::now();
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    for token_page in [
        Page::json_status(
            StatusCode::BAD_REQUEST,
            json!({"error": "temporarily_unavailable"}),
        ),
        Page::json_status(StatusCode::BAD_REQUEST, json!({"error": "server_error"})),
        Page::status(StatusCode::SERVICE_UNAVAILABLE),
        Page::raw(StatusCode::OK, "not-json"),
    ] {
        let fake = FakeFalcon::start().await;
        fake.set_token_pages(vec![token_page]);
        let collected = run_fixture(&fake, Some(northwind_roster(now)), &settings).await;
        assert_eq!(collected.failure, Some(Failure::TokenUnavailable));
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::SourceUnavailable)
        );
    }

    // 500 and invalid JSON on host listing -> Degraded (never Revoked, never Pass/Fail).
    for (page, expected_err) in [
        (
            Page::status(StatusCode::INTERNAL_SERVER_ERROR),
            SourceError::Unavailable,
        ),
        (
            Page::raw(StatusCode::OK, "<html>broken</html>"),
            SourceError::InvalidResponse,
        ),
    ] {
        let fake = FakeFalcon::start().await;
        fake.set(HOSTS_FIRST_PAGE, vec![page]);
        let collected = run_fixture(&fake, Some(northwind_roster(now)), &settings).await;
        assert_eq!(collected.receipt.inputs.hosts_error, Some(expected_err));
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::SourceUnavailable)
        );
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
    }
}

#[tokio::test]
async fn rate_limit_retries_with_retry_after_and_backoff_and_stops_beyond_budget() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device(COVERED, Some("SN-1"), None, Platform::Macos)],
    );
    let settings = settings_with(Some(7), None, Some(vec![]));

    // 1. Transient 429 on both token (without Retry-After) and hosts (with Retry-After: 0) recovers.
    let fake = FakeFalcon::start().await;
    fake.set_token_pages(vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS),
        Page::created(json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "bearer",
            "expires_in": 1800
        })),
    ]);
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(hosts_page(
                vec![host(
                    "aid-1",
                    Some("SN-1"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                )],
                None,
                None,
                Some(1),
                Vec::new(),
            )),
        ],
    );
    let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.token_hits(), 2);
    assert_eq!(fake.hits(HOSTS_FIRST_PAGE), 2);

    // 2. Host 429 beyond BACKOFF_DOUBLINGS + 1 retries -> RateLimited.
    let throttled = FakeFalcon::start().await;
    throttled.set(
        HOSTS_FIRST_PAGE,
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let collected = run_fixture(&throttled, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::RateLimit]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        throttled.hits(HOSTS_FIRST_PAGE),
        usize::try_from(BACKOFF_DOUBLINGS).unwrap() + 2
    );

    // 3. Token 429 beyond retry budget -> Failure::RateLimited.
    let throttled_token = FakeFalcon::start().await;
    throttled_token.set_token_pages(vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let collected = run_fixture(&throttled_token, Some(roster.clone()), &settings).await;
    assert_eq!(collected.failure, Some(Failure::RateLimited));
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        throttled_token.token_hits(),
        usize::try_from(BACKOFF_DOUBLINGS).unwrap() + 2
    );

    // 4. Retry-After exceeding deadline stops immediately on attempt 1 without sleeping.
    let long_wait = FakeFalcon::start().await;
    long_wait.set(
        HOSTS_FIRST_PAGE,
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "3600")],
    );
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        long_wait.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let short_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let collected = observe(&config, Some(roster), &settings, short_deadline).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(long_wait.hits(HOSTS_FIRST_PAGE), 1);

    // Verify HTTP-date Retry-After parsing.
    let base = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    assert_eq!(retry_after("45", base), Some(Duration::from_secs(45)));
    assert_eq!(
        retry_after("Mon, 07 Dec 2026 12:01:30 GMT", base),
        Some(Duration::from_secs(90))
    );
    assert_eq!(
        retry_after("Mon, 07 Dec 2026 11:00:00 GMT", base),
        Some(Duration::ZERO)
    );
    assert_eq!(retry_after("garbage", base), None);
}

#[tokio::test]
async fn multipage_cursor_paging_string_and_integer_offsets_dedup_loops_and_truncation() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device("d1", Some("SN-1"), None, Platform::Macos),
            roster_device("d2", Some("SN-2"), None, Platform::Windows),
            roster_device("d3", Some("SN-3"), None, Platform::Linux),
        ],
    );
    let settings = settings_with(Some(7), None, Some(vec![]));

    // 1. String `next` cursor across 3 pages + duplicate device_id across pages (last wins).
    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                // Stale on page 1, refreshed on page 3 -> last occurrence wins.
                host(
                    "aid-1",
                    Some("SN-1"),
                    None,
                    Some(now - ChronoDuration::days(30)),
                ),
            ],
            Some(json!("cursor-page-2")),
            Some(json!("ignored-offset")),
            Some(3),
            Vec::new(),
        ))],
    );
    fake.set(
        "/devices/combined/devices/v1?limit=10000&offset=cursor-page-2",
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-2",
                Some("SN-2"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            Some(json!("cursor-page-3")),
            Some(3),
            Vec::new(),
        ))],
    );
    fake.set(
        "/devices/combined/devices/v1?limit=10000&offset=cursor-page-3",
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-1",
                    Some("SN-1"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
                host(
                    "aid-3",
                    Some("SN-3"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
            ],
            None,
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.covered, 3);

    // 2. Integer `offset` cursor across 2 pages.
    let int_fake = FakeFalcon::start().await;
    int_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-1"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            Some(json!(1)),
            Some(3),
            Vec::new(),
        ))],
    );
    int_fake.set(
        "/devices/combined/devices/v1?limit=10000&offset=1",
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-2",
                    Some("SN-2"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
                host(
                    "aid-3",
                    Some("SN-3"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
            ],
            None,
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&int_fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);

    // 3. Mid-pagination failure on page 2 -> PaginationGap, partial items kept, never Pass/Fail.
    let broken_p2 = FakeFalcon::start().await;
    broken_p2.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-1"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            Some(json!("p2")),
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    broken_p2.set(
        "/devices/combined/devices/v1?limit=10000&offset=p2",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = run_fixture(&broken_p2, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(collected.receipt.inputs.hosts.len(), 1);
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::PaginationGap]
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::PaginationGap));

    // 4. Repeated cursor loop -> PaginationGap.
    let loop_fake = FakeFalcon::start().await;
    loop_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-1"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            Some(json!("loop-token")),
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    loop_fake.set(
        "/devices/combined/devices/v1?limit=10000&offset=loop-token",
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-2",
                Some("SN-2"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            Some(json!("loop-token")),
            None,
            Some(3),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&loop_fake, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        loop_fake.hits("/devices/combined/devices/v1?limit=10000&offset=loop-token"),
        1
    );

    // 5. Truncated listing (`total: Some(5)` with only 2 returned and no next cursor) -> PaginationGap.
    let truncated = FakeFalcon::start().await;
    truncated.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![
                host(
                    "aid-1",
                    Some("SN-1"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
                host(
                    "aid-2",
                    Some("SN-2"),
                    None,
                    Some(now - ChronoDuration::hours(1)),
                ),
            ],
            None,
            None,
            Some(5),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&truncated, Some(roster.clone()), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 6. Unparseable `last_seen` string deserializes cleanly to None -> Standing::LastSeenUnknown.
    let bad_ts_fake = FakeFalcon::start().await;
    bad_ts_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![json!({
                "device_id": "aid-1",
                "serial_number": "SN-1",
                "hostname": "h1",
                "platform_name": "Mac",
                "last_seen": "not-an-rfc3339-timestamp",
                "status": "normal",
                "reduced_functionality_mode": "no"
            })],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let single_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );
    let collected = run_fixture(&bad_ts_fake, Some(single_roster), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        standings_by_id(&collected.receipt)["d1"],
        Standing::LastSeenUnknown
    );
}

#[tokio::test]
async fn json_errors_array_classifies_401_403_429_and_other_codes() {
    let now = Utc::now();
    let roster = Some(northwind_roster(now));
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    for (code, expected_error, expected_health, expected_reason) in [
        (401, SourceError::Authentication, HealthState::Revoked, None),
        (
            403,
            SourceError::ScopeDenied,
            HealthState::Degraded,
            Some(CoverageReason::MissingPermission),
        ),
        (
            429,
            SourceError::RateLimited,
            HealthState::Degraded,
            Some(CoverageReason::RateLimit),
        ),
        (
            500,
            SourceError::InvalidResponse,
            HealthState::Degraded,
            Some(CoverageReason::SourceUnavailable),
        ),
    ] {
        let fake = FakeFalcon::start().await;
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                Vec::new(),
                None,
                None,
                None,
                vec![json!({"code": code, "message": "api error"})],
            ))],
        );
        let collected = run_fixture(&fake, roster.clone(), &settings).await;
        assert_eq!(
            collected.receipt.inputs.hosts_error,
            Some(expected_error),
            "code {code}"
        );
        assert_eq!(collected.health.state, expected_health, "code {code}");
        assert_eq!(collected.health.reason, expected_reason, "code {code}");
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "code {code}"
        );
        if code == 403 {
            assert_eq!(collected.receipt.inputs.missing_scopes, [HOSTS_SCOPE]);
        }
    }
}

#[tokio::test]
async fn offline_receipt_replay_and_portable_verify_judged_across_outcomes_and_tampering() {
    let now = Utc::now();
    let (_dir, file) = secret_file();

    let covered_fake = FakeFalcon::start().await;
    covered_fake.serve_all_covered(now);
    let mixed_fake = FakeFalcon::start().await;
    mixed_fake.serve_northwind(now);
    let denied_fake = FakeFalcon::start().await;
    denied_fake.deny_hosts_scope();
    let refused_fake = FakeFalcon::start().await;
    refused_fake.refuse_client();
    let throttled_fake = FakeFalcon::start().await;
    throttled_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let gap_fake = FakeFalcon::start().await;
    gap_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-COVERED-01"),
                None,
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            None,
            Some(5),
            Vec::new(),
        ))],
    );

    let all_set = settings_with(Some(7), Some(1), Some(vec!["SN-LOANER-05"]));
    let unset = unset_settings();
    let mut seen_outcomes = BTreeSet::new();

    for (fake, roster, current) in [
        (&covered_fake, Some(northwind_roster(now)), &all_set),
        (&mixed_fake, Some(northwind_roster(now)), &all_set),
        (&covered_fake, Some(northwind_roster(now)), &unset),
        (&covered_fake, None, &all_set),
        (
            &covered_fake,
            Some(incomplete_roster(Provider::Rippling, now)),
            &all_set,
        ),
        (&denied_fake, Some(northwind_roster(now)), &all_set),
        (&refused_fake, Some(northwind_roster(now)), &all_set),
        (&throttled_fake, Some(northwind_roster(now)), &all_set),
        (&gap_fake, Some(northwind_roster(now)), &all_set),
    ] {
        let config = Config::fixture_with_backoff(
            WORKSPACE,
            fake.origin.clone(),
            CLIENT_ID,
            file.clone(),
            FAST_BACKOFF,
        );
        let collected = observe(&config, roster, current, super::deadline()).await;
        seen_outcomes.insert(collected.receipt.assessment.outcome.as_str());

        // JSON round-trip and offline Receipt::replay (mutating stored outcome proves replay recomputes).
        let mut stored: Receipt =
            serde_json::from_value(serde_json::to_value(&collected.receipt).unwrap()).unwrap();
        let expected_outcome = collected.receipt.assessment.outcome;
        stored.assessment.outcome = match expected_outcome {
            Outcome::Passed => Outcome::Failed,
            Outcome::Failed | Outcome::InsufficientEvidence => Outcome::Passed,
        };
        assert_eq!(stored.replay(current).outcome, expected_outcome);
        assert_eq!(stored.replay_recorded(), Some(expected_outcome));

        let mut unknown = stored.clone();
        unknown.rule_version = "crowdstrike-falcon-sensor-coverage@0".to_owned();
        assert_eq!(unknown.replay_recorded(), None);

        verify_portable(&config, &collected);
    }
    assert_eq!(
        seen_outcomes,
        BTreeSet::from(["passed", "failed", "insufficient_evidence"])
    );

    // Tampering tests against portable::verify_judged / JUDGE.
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        covered_fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &all_set,
        super::deadline(),
    )
    .await;
    let (bundle, _) = verify_portable(&config, &collected);
    let base_record = bundle.record;

    // 1. Swapping recorded settings to unset changes verdict -> rejected.
    let mut swapped = base_record.clone();
    swapped["settings"] = serde_json::to_value(unset.all()).unwrap();
    assert!(
        exported_for(rules::RULE, swapped)
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .is_err()
    );

    // 2. Wrong setting label -> rejected.
    let mut wrong_label = base_record.clone();
    wrong_label["settings"][0]["label"] = json!("Tampered label");
    assert!(
        exported_for(rules::RULE, wrong_label)
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .is_err()
    );

    // 3. Bogus default on parameter with default: None -> rejected.
    let mut bogus_default = base_record.clone();
    bogus_default["settings"][0] = json!({
        "key": MAX_DAYS_SINCE_LAST_SEEN.key,
        "label": MAX_DAYS_SINCE_LAST_SEEN.label,
        "state": "default",
        "value": {"kind": "days", "days": 7},
        "source": "invented",
        "version": "1",
    });
    assert!(
        exported_for(rules::RULE, bogus_default)
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .is_err()
    );

    // 4. Missing judged payload -> rejected.
    let mut missing_judged = base_record.clone();
    missing_judged.as_object_mut().unwrap().remove("judged");
    assert!(
        exported_for(rules::RULE, missing_judged)
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .is_err()
    );

    // 5. excluded > 0 when excluded_serial_numbers is State::None or State::Unset -> rejected.
    for state in [
        settings_with(Some(7), Some(1), Some(vec![])),
        settings_with(Some(7), Some(1), None),
    ] {
        let mut tampered = base_record.clone();
        tampered["settings"] = serde_json::to_value(state.all()).unwrap();
        assert!(
            exported_for(rules::RULE, tampered)
                .replay_judged([rules::RULE], &[rules::JUDGE])
                .is_err()
        );
    }

    // 6. Direct JudgedInputs::consistent() rejection cases (incl. u32 overflow).
    let ts = Some(now);
    let invalid_cases = [
        // !judged with non-zero count
        JudgedInputs {
            judged: false,
            unknown_platform: 1,
            ..JudgedInputs::default()
        },
        // !judged with Some timestamp
        JudgedInputs {
            judged: false,
            oldest_matched_with_serial_last_seen: ts,
            ..JudgedInputs::default()
        },
        // matched_with_serial > 0 without timestamp
        JudgedInputs {
            judged: true,
            matched_with_serial: 1,
            oldest_matched_with_serial_last_seen: None,
            ..JudgedInputs::default()
        },
        // matched_without_serial == 0 with Some timestamp
        JudgedInputs {
            judged: true,
            matched_without_serial: 0,
            oldest_matched_without_serial_last_seen: ts,
            ..JudgedInputs::default()
        },
        // matched_without_serial + unmatched_without_serial > without_serial
        JudgedInputs {
            judged: true,
            without_serial: 1,
            matched_without_serial: 1,
            oldest_matched_without_serial_last_seen: ts,
            unmatched_without_serial: 1,
            ..JudgedInputs::default()
        },
        // without_serial > matched_without_serial + unmatched_without_serial + undecided
        JudgedInputs {
            judged: true,
            without_serial: 3,
            matched_without_serial: 1,
            oldest_matched_without_serial_last_seen: ts,
            unmatched_without_serial: 0,
            undecided: 1,
            ..JudgedInputs::default()
        },
        // u32 overflow in total computer counts
        JudgedInputs {
            judged: true,
            matched_with_serial: u32::MAX,
            oldest_matched_with_serial_last_seen: ts,
            unmatched_with_serial: 1,
            ..JudgedInputs::default()
        },
    ];
    for invalid in invalid_cases {
        assert!(!invalid.consistent(), "{invalid:?}");
        let mut tampered = base_record.clone();
        tampered["judged"] = serde_json::to_value(&invalid).unwrap();
        assert!(
            exported_for(rules::RULE, tampered)
                .replay_judged([rules::RULE], &[rules::JUDGE])
                .is_err(),
            "{invalid:?}"
        );
    }
}

#[test]
fn fleet_of_400_computers_exports_within_64_kib_and_passes_verify_judged() {
    let now = Utc::now();
    let mut devices = Vec::with_capacity(400);
    let mut hosts = Vec::with_capacity(400);
    for index in 0..400usize {
        let id = format!("comp-{index:04}");
        let serial = format!("SN-FLEET-{index:04}");
        let hostname = format!("comp-{index:04}.northwind.example");
        devices.push(roster_device(
            &id,
            Some(&serial),
            Some(&hostname),
            Platform::Macos,
        ));
        if index == 380 {
            // Leave comp-0380 unmatched (failing).
            continue;
        }
        let last_seen = if index == 381 {
            // Stale host (failing).
            Some(now - ChronoDuration::days(30))
        } else if index == 382 {
            // Missing last_seen (undecided).
            None
        } else {
            Some(now - ChronoDuration::hours(2))
        };
        hosts.push(rules::Host {
            device_id: format!("aid-{index:04}"),
            serial_number: Some(serial),
            hostname: Some(hostname),
            platform_name: Some("Mac".to_owned()),
            os_version: Some("15.1".to_owned()),
            agent_version: Some("7.18.18804.0".to_owned()),
            last_seen,
            status: Some("normal".to_owned()),
            reduced_functionality_mode: Some("no".to_owned()),
            product_type_desc: None,
            groups: Vec::new(),
            tags: Vec::new(),
            sensor_update_policy: None,
            internet_exposure: None,
        });
    }

    let inputs = Inputs {
        roster: Some(complete_roster(Provider::Rippling, now, devices)),
        hosts,
        ..Inputs::empty(now)
    };
    let settings = settings_with(Some(7), None, Some(vec![]));
    let assessment = assess(&inputs, &settings);
    assert_eq!(assessment.in_scope, 400);
    assert_eq!(assessment.covered, 397);
    assert_eq!(assessment.stale, 1);
    assert_eq!(assessment.unmatched, 1);
    assert_eq!(assessment.undecided, 1);
    assert_eq!(assessment.outcome, Outcome::Failed);

    let check = rules::result(
        WORKSPACE,
        "https://api.crowdstrike.com",
        "CrowdStrike Falcon (us-1)",
        &inputs,
        &assessment,
        &settings,
        now,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES);
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, Outcome::Failed.contract());

    // Failing and undecided computers must be prioritized ahead of covered computers.
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    for priority_key in [
        "computer-comp-0380",
        "computer-comp-0381",
        "computer-comp-0382",
    ] {
        assert!(keys.contains(&priority_key), "missing {priority_key}");
    }
    let listed_computers = keys
        .iter()
        .filter(|key| key.starts_with("computer-"))
        .count();
    assert!(listed_computers < 400);
    assert!(keys.contains(&"computers-not-listed"));
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_client_secret_token_or_secret_path_reaches_logs_debug_receipt_or_record() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(now);
    let (_dir, file) = secret_file();
    let file_path = file.display().to_string();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let settings = settings_with(Some(7), Some(1), Some(vec!["SN-LOANER-05"]));

    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let token = super::client::Falcon::new(fake.origin.clone())
        .unwrap()
        .token(CLIENT_ID, &secret, super::deadline())
        .await
        .unwrap();
    tracing::info!(?config, ?secret, ?token, "logged falcon config");

    let (bundle, _) = verify_portable(&config, &collected);
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    let config_debug = format!("{config:?}");
    let secret_debug = format!("{secret:?}");
    let token_debug = format!("{token:?}");
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();

    let observed_secrets = fake.secrets();
    assert!(
        observed_secrets.iter().any(|s| s == CLIENT_SECRET),
        "server should have seen client_secret"
    );
    assert!(
        observed_secrets.iter().any(|s| s == ACCESS_TOKEN),
        "server should have issued access_token"
    );
    assert!(logs.contains("logged falcon config"));

    for surface in [
        &receipt_json,
        &bundle_json,
        &config_debug,
        &secret_debug,
        &token_debug,
        &logs,
    ] {
        for forbidden in [CLIENT_SECRET, ACCESS_TOKEN, file_path.as_str()] {
            assert!(
                !surface.contains(forbidden),
                "secret material leaked into output"
            );
        }
    }
}

#[test]
fn deployment_config_validates_official_cloud_origins_and_security_boundaries() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );

    for (url, expected_base, expected_label) in [
        (
            "https://api.crowdstrike.com",
            "https://api.crowdstrike.com",
            "us-1",
        ),
        (
            "https://api.crowdstrike.com/",
            "https://api.crowdstrike.com",
            "us-1",
        ),
        (
            "https://api.us-2.crowdstrike.com",
            "https://api.us-2.crowdstrike.com",
            "us-2",
        ),
        (
            "https://api.eu-1.crowdstrike.com",
            "https://api.eu-1.crowdstrike.com",
            "eu-1",
        ),
        (
            "https://api.laggar.gcw.crowdstrike.com",
            "https://api.laggar.gcw.crowdstrike.com",
            "us-gov-1",
        ),
    ] {
        let cfg = Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL", url),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
                    "client-1234",
                ),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    "/run/secrets/falcon-secret",
                ),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.workspace(), "northwind");
        assert_eq!(cfg.base_url(), expected_base);
        assert_eq!(cfg.cloud_label(), expected_label);
        assert_eq!(
            cfg.target_name(),
            format!("CrowdStrike Falcon ({expected_label})")
        );
        assert!(!format!("{cfg:?}").contains("/run/secrets"));
    }

    let valid = [
        ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
            "https://api.crowdstrike.com",
        ),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
            "client-1234",
        ),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
            "/run/secrets/falcon-secret",
        ),
    ];

    // Missing shared OIDC or public demo mode is refused.
    assert!(Config::from_settings(&policy, false, env_reader(&valid)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_reader(&valid)).is_err());

    // Invalid base URLs, demo workspace, invalid client IDs, or blank secret path are refused.
    for bad_url in [
        "http://api.crowdstrike.com",
        "https://evil.example.com",
        "https://api.crowdstrike.com/oauth2",
        "https://api.crowdstrike.com?foo=bar",
        "https://api.crowdstrike.com#frag",
        "https://user:pass@api.crowdstrike.com",
        "https://api.crowdstrike.com:8443",
    ] {
        let mut settings = valid;
        settings[1].1 = bad_url;
        assert!(
            Config::from_settings(&policy, true, env_reader(&settings)).is_err(),
            "should reject {bad_url}"
        );
    }

    let mut demo_ws = valid;
    demo_ws[0].1 = "demo";
    assert!(Config::from_settings(&policy, true, env_reader(&demo_ws)).is_err());

    let mut bad_client_id = valid;
    bad_client_id[2].1 = "client with space";
    assert!(Config::from_settings(&policy, true, env_reader(&bad_client_id)).is_err());

    let mut blank_secret_file = valid;
    blank_secret_file[3].1 = "   ";
    assert!(Config::from_settings(&policy, true, env_reader(&blank_secret_file)).is_err());

    // Blank secret file contents yield SecretUnreadable at run time.
    let (_dir, blank_file) = secret_file_with("   \n");
    assert!(ClientSecret::new(&std::fs::read_to_string(blank_file).unwrap()).is_none());

    // Parameter validators accept valid test setting values and refuse wrong kinds.
    assert!(MAX_DAYS_SINCE_LAST_SEEN.accepts(&SettingValue::Days { days: 7 }));
    assert!(MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Count { count: 0 }));
    assert!(MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Count { count: 5 }));
    assert!(!MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Range { min: 0, max: 5 }));
    assert!(EXCLUDED_SERIAL_NUMBERS.accepts(&SettingValue::Names {
        names: vec!["SN-1".to_owned()],
    }));
}

fn verify_inputs_portable(inputs: Inputs, settings: &Settings) -> Receipt {
    let observed_at = inputs.observed_at;
    let receipt = Receipt::new(inputs, settings);
    let check = rules::result(
        WORKSPACE,
        "https://api.crowdstrike.com",
        "CrowdStrike Falcon (us-1)",
        &receipt.inputs,
        &receipt.assessment,
        settings,
        observed_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, check.outcome());
    receipt
}

#[test]
fn hostname_fallback_never_steals_host_from_excluded_ambiguous_or_other_roster_device() {
    let observed = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let recent = observed - ChronoDuration::hours(1);
    let make_host = |id: &str, serial: Option<&str>, hostname: Option<&str>| rules::Host {
        device_id: id.to_owned(),
        serial_number: serial.map(str::to_owned),
        hostname: hostname.map(str::to_owned),
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(recent),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };

    // Case A: excluded computer's Falcon host cannot be stolen by a serial-less sibling sharing
    // the same hostname -> Failed (not Passed).
    let excluded_roster = complete_roster(
        Provider::Rippling,
        observed,
        vec![
            roster_device("d1", Some("SN-EX"), Some("k.example"), Platform::Macos),
            roster_device("d2", None, Some("k.example"), Platform::Macos),
        ],
    );
    let excluded_inputs = Inputs {
        roster: Some(excluded_roster),
        hosts: vec![make_host("aid-1", Some("SN-EX"), Some("k.example"))],
        ..Inputs::empty(observed)
    };
    let excluded_settings = settings_with(Some(7), Some(1), Some(vec!["SN-EX"]));
    let excluded_receipt = Receipt::new(excluded_inputs, &excluded_settings);
    let excluded_map = standings_by_id(&excluded_receipt);
    assert_eq!(excluded_map["d1"], Standing::Excluded);
    assert_eq!(excluded_map["d2"], Standing::Unmatched);
    assert_eq!(excluded_receipt.assessment.outcome, Outcome::Failed);

    // Case B: ambiguous computer's serial-matched hosts are all reserved so a serial-less sibling
    // sharing one of those hostnames stays Unmatched -> Failed (not InsufficientEvidence).
    let ambiguous_roster = complete_roster(
        Provider::Rippling,
        observed,
        vec![
            roster_device("d1", Some("SN-1"), Some("s.example"), Platform::Macos),
            roster_device("d2", None, Some("s.example"), Platform::Macos),
        ],
    );
    let ambiguous_inputs = Inputs {
        roster: Some(ambiguous_roster),
        hosts: vec![
            make_host("aid-1", Some("SN-1"), Some("s.example")),
            make_host("aid-2", Some("SN-1"), Some("o.example")),
        ],
        ..Inputs::empty(observed)
    };
    let none_excluded = settings_with(Some(7), Some(2), Some(vec![]));
    let ambiguous_receipt = Receipt::new(ambiguous_inputs, &none_excluded);
    let ambiguous_map = standings_by_id(&ambiguous_receipt);
    assert_eq!(ambiguous_map["d1"], Standing::Ambiguous);
    assert_eq!(ambiguous_map["d2"], Standing::Unmatched);
    assert_eq!(ambiguous_receipt.assessment.outcome, Outcome::Failed);

    // Case C: Platform::Other and non-computer roster devices also reserve their serial-matched
    // Falcon hosts against Pass 2 hostname fallback.
    let other_roster = complete_roster(
        Provider::Rippling,
        observed,
        vec![
            roster_device("d-oth", Some("SN-O"), Some("o.example"), Platform::Other),
            roster_device("d-ios", Some("SN-I"), Some("i.example"), Platform::Ios),
            roster_device("d2", None, Some("o.example"), Platform::Linux),
            roster_device("d3", None, Some("i.example"), Platform::Linux),
        ],
    );
    let other_inputs = Inputs {
        roster: Some(other_roster),
        hosts: vec![
            make_host("aid-oth", Some("SN-O"), Some("o.example")),
            make_host("aid-ios", Some("SN-I"), Some("i.example")),
        ],
        ..Inputs::empty(observed)
    };
    let other_receipt = Receipt::new(other_inputs, &none_excluded);
    let other_map = standings_by_id(&other_receipt);
    assert_eq!(other_map["d-oth"], Standing::PlatformUnknown);
    assert_eq!(other_map["d-ios"], Standing::OutOfScope);
    assert_eq!(other_map["d2"], Standing::Unmatched);
    assert_eq!(other_map["d3"], Standing::Unmatched);
    assert_eq!(other_receipt.assessment.outcome, Outcome::Failed);
}

#[tokio::test]
async fn pagination_zero_offset_integer_final_page_and_duplicate_id_truncation() {
    let now = Utc::now();
    let recent = Some(now - ChronoDuration::hours(1));
    let settings = settings_with(Some(7), None, Some(vec![]));
    let two_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device("d1", Some("SN-1"), None, Platform::Macos),
            roster_device("d2", Some("SN-2"), None, Platform::Windows),
        ],
    );
    let one_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );

    // 1. Empty tenant returning `offset: 0` with `total: None` finishes cleanly.
    let empty_zero = FakeFalcon::start().await;
    let body = hosts_page(Vec::new(), None, Some(json!(0)), None, Vec::new());
    empty_zero.set(HOSTS_FIRST_PAGE, vec![Page::ok(body)]);
    let collected = run_fixture(&empty_zero, Some(two_roster.clone()), &settings).await;
    let inputs = &collected.receipt.inputs;
    let assessment = &collected.receipt.assessment;
    assert_eq!(inputs.hosts_error, None);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.unmatched, 2);

    // 2. Single-page echo `offset: 0` when `seen_ids.len() >= total` finishes without looping.
    let single_zero = FakeFalcon::start().await;
    let h1 = host("aid-1", Some("SN-1"), None, recent);
    let body = hosts_page(vec![h1], None, Some(json!(0)), Some(1), Vec::new());
    single_zero.set(HOSTS_FIRST_PAGE, vec![Page::ok(body)]);
    let collected = run_fixture(&single_zero, Some(one_roster), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(single_zero.hits(HOSTS_FIRST_PAGE), 1);

    // 3. Final page echoing integer `offset == total` finishes cleanly.
    let int_final = FakeFalcon::start().await;
    let p1 = hosts_page(
        vec![host("aid-1", Some("SN-1"), None, recent)],
        None,
        Some(json!(1)),
        Some(2),
        Vec::new(),
    );
    let p2 = hosts_page(
        vec![host("aid-2", Some("SN-2"), None, recent)],
        None,
        Some(json!(2)),
        Some(2),
        Vec::new(),
    );
    int_final.set(HOSTS_FIRST_PAGE, vec![Page::ok(p1)]);
    int_final.set(
        "/devices/combined/devices/v1?limit=10000&offset=1",
        vec![Page::ok(p2)],
    );
    let collected = run_fixture(&int_final, Some(two_roster.clone()), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);

    // 4. Cross-page duplicate `device_id`: 3 raw rows but only 2 distinct IDs vs `total: 3`
    //    -> PaginationGap.
    let dup_fake = FakeFalcon::start().await;
    let p1 = hosts_page(
        vec![
            host("aid-1", Some("SN-1"), None, recent),
            host("aid-2", Some("SN-2"), None, recent),
        ],
        Some(json!("p2")),
        None,
        Some(3),
        Vec::new(),
    );
    let p2 = hosts_page(
        vec![host("aid-1", Some("SN-1"), None, recent)],
        None,
        None,
        Some(3),
        Vec::new(),
    );
    dup_fake.set(HOSTS_FIRST_PAGE, vec![Page::ok(p1)]);
    dup_fake.set(
        "/devices/combined/devices/v1?limit=10000&offset=p2",
        vec![Page::ok(p2)],
    );
    let collected = run_fixture(&dup_fake, Some(two_roster), &settings).await;
    let inputs = &collected.receipt.inputs;
    let assessment = &collected.receipt.assessment;
    assert_eq!(inputs.hosts_error, Some(SourceError::PaginationGap));
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn blank_access_token_on_200_fails_as_token_unavailable_degraded() {
    let now = Utc::now();
    let roster = northwind_roster(now);
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    for raw_token in ["", "   \t\n "] {
        let fake = FakeFalcon::start().await;
        let page = Page::ok(json!({"access_token": raw_token, "expires_in": 1799}));
        fake.set_token_pages(vec![page]);
        let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
        let health = &collected.health;
        let assessment = &collected.receipt.assessment;
        assert_eq!(collected.failure, Some(Failure::TokenUnavailable));
        assert_eq!(health.state, HealthState::Degraded);
        assert_eq!(health.reason, Some(CoverageReason::SourceUnavailable));
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(fake.hits(HOSTS_FIRST_PAGE), 0);
    }
}

#[test]
fn zero_in_scope_complete_rosters_and_zero_boundaries_verify_portably() {
    let observed = Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap();
    let make_host = |id: &str, serial: &str, last_seen| rules::Host {
        device_id: id.to_owned(),
        serial_number: Some(serial.to_owned()),
        hostname: None,
        platform_name: Some("Mac".to_owned()),
        os_version: None,
        agent_version: Some("7.18.0".to_owned()),
        last_seen: Some(last_seen),
        status: Some("normal".to_owned()),
        reduced_functionality_mode: Some("no".to_owned()),
        product_type_desc: None,
        groups: Vec::new(),
        tags: Vec::new(),
        sensor_update_policy: None,
        internet_exposure: None,
    };

    // 1. Complete rosters with zero in-scope computers (empty, mobile-only, and all-excluded)
    //    yield InsufficientEvidence with Complete coverage and verify portably.
    let zero_cases = [
        (
            complete_roster(Provider::Rippling, observed, Vec::new()),
            settings_with(Some(7), Some(0), Some(vec![])),
            0u32,
        ),
        (
            complete_roster(
                Provider::Rippling,
                observed,
                vec![roster_device("p1", Some("SN-P1"), None, Platform::Ios)],
            ),
            settings_with(Some(7), Some(0), Some(vec![])),
            0u32,
        ),
        (
            complete_roster(
                Provider::Rippling,
                observed,
                vec![
                    roster_device("e1", Some("SN-E1"), None, Platform::Macos),
                    roster_device("e2", Some("SN-E2"), None, Platform::Windows),
                ],
            ),
            settings_with(Some(7), Some(0), Some(vec!["SN-E1", "SN-E2"])),
            2u32,
        ),
    ];
    for (roster, settings, expected_excluded) in zero_cases {
        let inputs = Inputs {
            roster: Some(roster),
            ..Inputs::empty(observed)
        };
        let receipt = verify_inputs_portable(inputs, &settings);
        let assessment = &receipt.assessment;
        assert_eq!(assessment.coverage, CoverageState::Complete);
        assert_eq!(assessment.in_scope, 0);
        assert_eq!(assessment.excluded, expected_excluded);
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    }

    // 2. `0..=0` missing-serial range with `without_serial == 0` passes and verifies portably,
    //    and replaying that receipt under unset settings reverts to InsufficientEvidence.
    let one_device = complete_roster(
        Provider::Rippling,
        observed,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );
    let zero_serial_inputs = Inputs {
        roster: Some(one_device.clone()),
        hosts: vec![make_host(
            "aid-1",
            "SN-1",
            observed - ChronoDuration::hours(1),
        )],
        ..Inputs::empty(observed)
    };
    let zero_serial_settings = settings_with(Some(7), Some(0), Some(vec![]));
    let passed = verify_inputs_portable(zero_serial_inputs, &zero_serial_settings);
    assert_eq!(passed.assessment.outcome, Outcome::Passed);
    assert_eq!(passed.assessment.without_serial, 0);
    let replayed = passed.replay(&unset_settings());
    assert_eq!(replayed.outcome, Outcome::InsufficientEvidence);

    // 3. `maxDaysSinceLastSeen = 0`: `last_seen == observed` passes; 1 second older fails.
    let zero_days_settings = settings_with(Some(0), Some(0), Some(vec![]));
    let at_zero = Inputs {
        roster: Some(one_device.clone()),
        hosts: vec![make_host("aid-1", "SN-1", observed)],
        ..Inputs::empty(observed)
    };
    let at_zero_receipt = verify_inputs_portable(at_zero, &zero_days_settings);
    assert_eq!(at_zero_receipt.assessment.outcome, Outcome::Passed);

    let past_zero = Inputs {
        roster: Some(one_device),
        hosts: vec![make_host(
            "aid-1",
            "SN-1",
            observed - ChronoDuration::seconds(1),
        )],
        ..Inputs::empty(observed)
    };
    let past_zero_receipt = verify_inputs_portable(past_zero, &zero_days_settings);
    assert_eq!(past_zero_receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(past_zero_receipt.assessment.stale, 1);
}

fn falcon_filler_host(index: usize, recent_rfc3339: &str) -> serde_json::Value {
    json!({
        "device_id": format!("aid-filler-{index:05}"),
        "serial_number": format!("SN-FILLER-{index:05}"),
        "hostname": format!("filler-{index:05}.northwind.example"),
        "platform_name": "Mac",
        "os_version": "macOS 15.1",
        "agent_version": "7.18.18804.0",
        "last_seen": recent_rfc3339,
        "status": "normal",
        "reduced_functionality_mode": "no"
    })
}

fn falcon_full_page(
    first_host: serde_json::Value,
    start_index: usize,
    recent: &str,
) -> Vec<serde_json::Value> {
    let mut page = Vec::with_capacity(PAGE_LIMIT);
    page.push(first_host);
    for offset in 1..PAGE_LIMIT {
        page.push(falcon_filler_host(start_index + offset, recent));
    }
    assert_eq!(page.len(), PAGE_LIMIT);
    page
}

#[tokio::test]
async fn missing_or_null_meta_and_pagination_fail_closed_as_pagination_gap() {
    let now = Utc::now();
    let recent = Some(now - ChronoDuration::hours(1));
    let settings = settings_with(Some(7), None, Some(vec![]));
    let one_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );
    let two_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device("d1", Some("SN-1"), None, Platform::Macos),
            roster_device("d2", Some("SN-2"), None, Platform::Windows),
        ],
    );
    let h1 = || host("aid-1", Some("SN-1"), None, recent);
    let h2 = || host("aid-2", Some("SN-2"), None, recent);

    // Page 1 with `meta` absent, `meta: null`, `meta.pagination` absent, or `meta.pagination: null`
    // fails closed as PaginationGap (never falsely Failed on empty resources or falsely Passed on
    // matching resources).
    for (label, body) in [
        (
            "meta_absent_empty",
            json!({ "resources": [], "errors": [] }),
        ),
        (
            "meta_absent_nonempty",
            json!({ "resources": [h1()], "errors": [] }),
        ),
        (
            "meta_null",
            json!({ "meta": null, "resources": [h1()], "errors": [] }),
        ),
        (
            "pagination_absent",
            json!({ "meta": {}, "resources": [h1()], "errors": [] }),
        ),
        (
            "pagination_null",
            json!({ "meta": { "pagination": null }, "resources": [h1()], "errors": [] }),
        ),
    ] {
        let fake = FakeFalcon::start().await;
        fake.set(HOSTS_FIRST_PAGE, vec![Page::ok(body)]);
        let collected = run_fixture(&fake, Some(one_roster.clone()), &settings).await;
        assert_eq!(
            collected.receipt.inputs.hosts_error,
            Some(SourceError::PaginationGap),
            "{label}"
        );
        assert!(collected.receipt.inputs.hosts.is_empty(), "{label}");
        assert_eq!(
            collected.receipt.assessment.coverage,
            CoverageState::Unknown,
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.coverage_reasons,
            [CoverageReason::PaginationGap],
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(collected.health.state, HealthState::Degraded, "{label}");
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::PaginationGap),
            "{label}"
        );
    }

    // Page 2 with `meta` absent/null or `meta.pagination` absent/null fails closed as
    // PaginationGap with Partial coverage preserving page 1's hosts.
    for (label, page2_body) in [
        (
            "p2_meta_absent",
            json!({ "resources": [h2()], "errors": [] }),
        ),
        (
            "p2_meta_null",
            json!({ "meta": null, "resources": [h2()], "errors": [] }),
        ),
        (
            "p2_pagination_absent",
            json!({ "meta": {}, "resources": [h2()], "errors": [] }),
        ),
        (
            "p2_pagination_null",
            json!({ "meta": { "pagination": null }, "resources": [h2()], "errors": [] }),
        ),
    ] {
        let fake = FakeFalcon::start().await;
        fake.set(
            HOSTS_FIRST_PAGE,
            vec![Page::ok(hosts_page(
                vec![h1()],
                Some(json!("p2")),
                None,
                None,
                Vec::new(),
            ))],
        );
        fake.set(
            "/devices/combined/devices/v1?limit=10000&offset=p2",
            vec![Page::ok(page2_body)],
        );
        let collected = run_fixture(&fake, Some(two_roster.clone()), &settings).await;
        assert_eq!(
            collected.receipt.inputs.hosts_error,
            Some(SourceError::PaginationGap),
            "{label}"
        );
        assert_eq!(collected.receipt.inputs.hosts.len(), 1, "{label}");
        assert_eq!(
            collected.receipt.assessment.coverage,
            CoverageState::Partial,
            "{label}"
        );
        assert_eq!(
            collected.receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
    }
}

#[tokio::test]
async fn full_page_without_cursor_or_total_fails_closed_as_pagination_gap() {
    let now = Utc::now();
    let recent_at = now - ChronoDuration::hours(1);
    let recent = Some(recent_at);
    let recent_rfc3339 = recent_at.to_rfc3339();
    let settings = settings_with(Some(7), None, Some(vec![]));
    let one_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );
    let two_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device("d1", Some("SN-1"), None, Platform::Macos),
            roster_device("d2", Some("SN-2"), None, Platform::Windows),
        ],
    );
    let h1 = host("aid-1", Some("SN-1"), None, recent);
    let h2 = host("aid-2", Some("SN-2"), None, recent);
    let full_page = falcon_full_page(h1.clone(), 0, &recent_rfc3339);

    // Page 1 full page (PAGE_LIMIT = 10,000 hosts) with no cursor and no `total` -> PaginationGap.
    let full_no_total_p1 = FakeFalcon::start().await;
    full_no_total_p1.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            full_page,
            None,
            None,
            None,
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&full_no_total_p1, Some(one_roster), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(collected.receipt.inputs.hosts.len(), PAGE_LIMIT);
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::PaginationGap]
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::PaginationGap));

    // Page 2 full page with no cursor and no `total` -> PaginationGap.
    let full_no_total_p2 = FakeFalcon::start().await;
    full_no_total_p2.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![h1],
            Some(json!("p2-full")),
            None,
            None,
            Vec::new(),
        ))],
    );
    let full_page_2 = falcon_full_page(h2, PAGE_LIMIT, &recent_rfc3339);
    full_no_total_p2.set(
        "/devices/combined/devices/v1?limit=10000&offset=p2-full",
        vec![Page::ok(hosts_page(
            full_page_2,
            None,
            None,
            None,
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&full_no_total_p2, Some(two_roster), &settings).await;
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn normal_last_page_completes_cleanly() {
    let now = Utc::now();
    let recent_at = now - ChronoDuration::hours(1);
    let recent = Some(recent_at);
    let recent_rfc3339 = recent_at.to_rfc3339();
    let settings = settings_with(Some(7), None, Some(vec![]));
    let one_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![roster_device("d1", Some("SN-1"), None, Platform::Macos)],
    );
    let two_roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device("d1", Some("SN-1"), None, Platform::Macos),
            roster_device("d2", Some("SN-2"), None, Platform::Windows),
        ],
    );
    let h1 = host("aid-1", Some("SN-1"), None, recent);
    let h2 = host("aid-2", Some("SN-2"), None, recent);
    let full_page = falcon_full_page(h1, 0, &recent_rfc3339);

    // (a) Full page 1 with cursor followed by short last page 2 (no cursor, no `total`) -> Complete + Passed.
    let normal_last = FakeFalcon::start().await;
    normal_last.serve_extra_endpoints_empty();
    normal_last.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            full_page.clone(),
            Some(json!("last-page")),
            None,
            None,
            Vec::new(),
        ))],
    );
    normal_last.set(
        "/devices/combined/devices/v1?limit=10000&offset=last-page",
        vec![Page::ok(json!({
            "meta": { "pagination": { "limit": PAGE_LIMIT } },
            "resources": [h2],
            "errors": []
        }))],
    );
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        normal_last.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let collected = observe(&config, Some(two_roster), &settings, super::deadline()).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.inputs.hosts.len(), PAGE_LIMIT + 1);
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.health.state, HealthState::Verified);
    verify_portable(&config, &collected);

    // (b) Exact full single page whose `total` confirms all hosts were read -> Complete + Passed.
    let exact_total = FakeFalcon::start().await;
    exact_total.serve_extra_endpoints_empty();
    exact_total.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            full_page,
            None,
            None,
            Some(PAGE_LIMIT),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&exact_total, Some(one_roster), &settings).await;
    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(collected.receipt.inputs.hosts.len(), PAGE_LIMIT);
    assert_eq!(
        collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.health.state, HealthState::Verified);
}

#[tokio::test]
async fn multi_mdm_incomplete_roster_names_only_incomplete_source_and_legacy_single_receipt_replays()
 {
    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-legacy-1",
                Some("SN-LEGACY-01"),
                Some("legacy-mac.corp.example"),
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let settings = settings_with(Some(7), Some(0), None);
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );

    // Multi-MDM incomplete subset: assessment.roster_source names ONLY Kandji (Iru) while the
    // CheckResult observation names Kandji (Iru) and all active contributing MDMs.
    let multi_incomplete = Recorded {
        provider: Provider::Intune,
        providers: vec![Provider::Intune, Provider::Kandji],
        incomplete_providers: vec![Provider::Kandji],
        roster: crate::device_roster::Roster {
            as_of: now - ChronoDuration::minutes(10),
            complete: false,
            devices: Vec::new(),
        },
    };
    let collected = observe(
        &config,
        Some(multi_incomplete),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.roster_source.as_deref(),
        Some("Kandji (Iru)")
    );
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    let detail = check
        .observations()
        .iter()
        .find(|obs| obs.key == "computers")
        .map(|obs| obs.detail.as_str())
        .unwrap();
    assert_eq!(
        detail,
        "The latest device roster from Kandji (Iru) is incomplete (active device connectors: Microsoft Intune, Kandji (Iru)), so managed computers cannot be judged."
    );

    // Legacy single-MDM JSON receipt (without `providers` / `incompleteProviders`) replays cleanly.
    let single_roster = complete_roster(
        Provider::Rippling,
        now - ChronoDuration::minutes(5),
        vec![roster_device(
            "dev-legacy-1",
            Some("SN-LEGACY-01"),
            Some("legacy-mac.corp.example"),
            Platform::Macos,
        )],
    );
    let collected_single =
        observe(&config, Some(single_roster), &settings, super::deadline()).await;
    let mut legacy_json = serde_json::to_value(&collected_single.receipt).unwrap();
    let roster_obj = legacy_json["inputs"]["roster"].as_object_mut().unwrap();
    assert!(!roster_obj.contains_key("providers"));
    assert!(!roster_obj.contains_key("incompleteProviders"));
    let replayed: Receipt = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(replayed.replay(&settings).outcome, Outcome::Passed);
    assert_eq!(
        replayed.replay(&settings).roster_source.as_deref(),
        Some("Rippling")
    );
    assert_eq!(replayed.replay_recorded(), Some(Outcome::Passed));
}

#[tokio::test]
async fn stalled_duplicate_offset_pages_fail_closed_with_pagination_gap() {
    use super::{
        client::{ALERTS_QUERY_PAGE_LIMIT, SENSOR_UPDATE_POLICIES_PAGE_LIMIT},
        test_support::{alerts_query_path, offset_page, sensor_update_policies_path},
    };

    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(Utc::now());

    // Server reports total = 2 but ignores offset on page 2 and repeats the same alert ID.
    let repeated_alert_page = offset_page(
        vec![json!("alert-dup-1")],
        Some(0),
        Some(ALERTS_QUERY_PAGE_LIMIT),
        Some(2),
        Vec::new(),
    );
    fake.set(
        &alerts_query_path(None),
        vec![Page::ok(repeated_alert_page.clone())],
    );
    fake.set(
        &alerts_query_path(Some(1)),
        vec![Page::ok(repeated_alert_page)],
    );

    // Server reports total = 2 but ignores offset on page 2 and repeats the same policy ID.
    let repeated_policy_page = offset_page(
        vec![json!({
            "id": "pol-dup-1",
            "name": "Duplicate Policy",
            "platform_name": "Windows",
            "enabled": true,
            "settings": { "build": "7.18", "uninstall_protection": "ENABLED" }
        })],
        Some(0),
        Some(SENSOR_UPDATE_POLICIES_PAGE_LIMIT),
        Some(2),
        Vec::new(),
    );
    fake.set(
        &sensor_update_policies_path(None),
        vec![Page::ok(repeated_policy_page.clone())],
    );
    fake.set(
        &sensor_update_policies_path(Some("1")),
        vec![Page::ok(repeated_policy_page)],
    );

    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        secret_path,
        FAST_BACKOFF,
    );
    let collected = super::observe_all(
        &config,
        None,
        &rules::RuleSettings::defaults(),
        super::deadline(),
    )
    .await;

    assert_eq!(
        collected.receipt.inputs.alerts_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.inputs.sensor_update_policies_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(fake.hits(&alerts_query_path(Some(2))), 0);
    assert_eq!(fake.hits(&sensor_update_policies_path(Some("2"))), 0);
}

#[tokio::test]
async fn unrelated_scope_403_does_not_contaminate_sensor_coverage_observations() {
    use super::test_support::alerts_query_path;

    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(now);
    fake.set(
        &alerts_query_path(None),
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({"errors": [{"code": 403, "message": "missing Alerts: READ"}]}),
        )],
    );

    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        secret_path,
        FAST_BACKOFF,
    );
    let sensor_settings = settings_with(Some(7), Some(1), Some(vec!["SN-LOANER-05"]));
    let rule_settings = rules::RuleSettings::with_sensor_coverage(sensor_settings.clone());
    let collected = super::observe_all(
        &config,
        Some(northwind_roster(now)),
        &rule_settings,
        super::deadline(),
    )
    .await;

    assert_eq!(collected.receipt.inputs.hosts_error, None);
    assert_eq!(
        collected.receipt.inputs.alerts_error,
        Some(SourceError::ScopeDenied)
    );
    assert!(
        collected
            .receipt
            .inputs
            .missing_scopes
            .iter()
            .any(|scope| scope == rules::ALERTS_SCOPE)
    );
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);

    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &sensor_settings,
        collected.started_at,
    );
    assert!(
        check
            .observations()
            .iter()
            .all(|obs| !obs.key.starts_with("scope-")),
        "unrelated 403 must not emit scope-* observations on sensor-coverage: {:?}",
        check.observations()
    );
    let (bundle, _) = verify_portable(&config, &collected);
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    assert!(!bundle_json.contains(rules::ALERTS_SCOPE));

    // Even when Hosts: READ is also denied alongside Alerts: READ, emit ONLY scope-Hosts: READ.
    let mut both_denied = Inputs::empty(now);
    both_denied.hosts_error = Some(SourceError::ScopeDenied);
    both_denied.alerts_error = Some(SourceError::ScopeDenied);
    both_denied.missing_scopes = vec![HOSTS_SCOPE.to_owned(), rules::ALERTS_SCOPE.to_owned()];
    let denied_assessment = assess(&both_denied, &sensor_settings);
    let denied_check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &both_denied,
        &denied_assessment,
        &sensor_settings,
        now,
    );
    let scope_keys: Vec<&str> = denied_check
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("scope-"))
        .map(|obs| obs.key.as_str())
        .collect();
    assert_eq!(scope_keys, [format!("scope-{HOSTS_SCOPE}")]);
}

#[test]
fn frozen_pre_pr_receipt_deserializes_replays_and_isolates_scopes_and_coverage() {
    use super::{
        alerts_triaged, discover_asset_discovery, edr_telemetry_coverage,
        sensor_uninstall_protection, spotlight_scanner_active,
    };

    // Literal pre-PR Receipt JSON matching origin/main (1a2ccd80d): omits `multiRuleCollected`,
    // all new Host/Inputs/Receipt fields, and `roster.{providers,incompleteProviders}`.
    let frozen_json = json!({
        "ruleVersion": "crowdstrike-falcon-sensor-coverage@1",
        "inputs": {
            "observedAt": "2026-12-01T12:00:00Z",
            "roster": {
                "provider": "rippling",
                "roster": {
                    "asOf": "2026-12-01T11:55:00Z",
                    "complete": true,
                    "devices": [{
                        "id": "dev-legacy-1",
                        "serialNumber": "SN-LEGACY-01",
                        "hostname": "legacy-mac.corp.example",
                        "entraDeviceId": null,
                        "platform": "macos",
                        "sourcePlatform": "macOS"
                    }]
                }
            },
            "hosts": [{
                "deviceId": "aid-legacy-1",
                "serialNumber": "SN-LEGACY-01",
                "hostname": "legacy-mac.corp.example",
                "platformName": "Mac",
                "osVersion": "macOS 15.1",
                "agentVersion": "7.18.18804.0",
                "lastSeen": "2026-12-01T11:00:00Z",
                "status": "normal",
                "reducedFunctionalityMode": "no"
            }],
            "hostsError": null,
            "missingScopes": []
        },
        "parameters": {
            "maxDaysSinceLastSeen": 7,
            "maxComputersWithoutSerial": 0,
            "excludedSerialNumbers": []
        },
        "assessment": {
            "outcome": "passed",
            "coverage": "complete",
            "coverageReasons": [],
            "missingParameters": [],
            "rosterSource": "Rippling",
            "rosterComplete": true,
            "inScope": 1,
            "covered": 1,
            "stale": 0,
            "unmatched": 0,
            "undecided": 0,
            "excluded": 0,
            "withoutSerial": 0,
            "computers": [{
                "deviceId": "dev-legacy-1",
                "serialNumber": "SN-LEGACY-01",
                "hostname": "legacy-mac.corp.example",
                "platform": "macos",
                "matchedFalconDeviceId": "aid-legacy-1",
                "matchedBy": "serial",
                "agentVersion": "7.18.18804.0",
                "lastSeen": "2026-12-01T11:00:00Z",
                "standing": "covered",
                "reason": "Matched a Falcon host reporting within the last-seen window."
            }],
            "unmatchedComputers": [],
            "unmatchedHosts": []
        }
    });

    let receipt: Receipt = serde_json::from_value(frozen_json).unwrap();
    assert!(!receipt.inputs.multi_rule_collected);
    assert!(receipt.inputs.spotlight_summary.is_none());
    assert!(!receipt.inputs.has_spotlight_records());
    assert!(receipt.inputs.hosts[0].internet_exposure.is_none());
    assert!(receipt.inputs.hosts[0].sensor_update_policy.is_none());
    assert!(receipt.alerts_triaged.is_none());
    assert!(receipt.discover_asset_discovery.is_none());
    assert!(receipt.edr_telemetry_coverage.is_none());
    assert!(receipt.sensor_uninstall_protection.is_none());
    assert!(receipt.spotlight_scanner_active.is_none());

    let sensor_settings = settings_with(Some(7), Some(0), Some(vec![]));
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));
    assert_eq!(receipt.replay(&sensor_settings).outcome, Outcome::Passed);
    assert_eq!(
        receipt.replay(&unset_settings()).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        receipt.stored_outcome_for(rules::RULE_ID),
        Some(Outcome::Passed)
    );
    assert_eq!(
        receipt.replay_rule(rules::RULE_ID, Some(&sensor_settings)),
        Some(Outcome::Passed)
    );

    let defaults = rules::RuleSettings::defaults();
    for (rule_id, rule_settings) in [
        (alerts_triaged::RULE_ID, Some(&defaults.alerts_triaged)),
        (
            discover_asset_discovery::RULE_ID,
            Some(&defaults.discover_asset_discovery),
        ),
        (
            edr_telemetry_coverage::RULE_ID,
            Some(&defaults.edr_telemetry_coverage),
        ),
        (sensor_uninstall_protection::RULE_ID, None),
        (
            spotlight_scanner_active::RULE_ID,
            Some(&defaults.spotlight_scanner_active),
        ),
    ] {
        assert_eq!(
            receipt.stored_outcome_for(rule_id),
            None,
            "pre-PR receipt must not claim stored outcome for {rule_id}"
        );
        assert_eq!(
            receipt.replay_rule(rule_id, rule_settings),
            None,
            "pre-PR receipt must not replay {rule_id}"
        );
    }

    // Legacy single-rule receipt also must not trigger secondary endpoint health degradation.
    let health = rules::run_health(&receipt.inputs, None, true);
    assert_eq!(health.state, HealthState::Verified);
    assert_eq!(health.reason, None);
}

#[test]
fn spotlight_accumulator_and_optional_netscan_run_health_invariants() {
    use super::rules::{
        MAX_CLOCK_SKEW, SpotlightAccumulator, SpotlightExposureClaim, SpotlightVulnerability,
        summarize_spotlight,
    };

    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let valid_updated = now - ChronoDuration::hours(2);
    let valid_created = now - ChronoDuration::hours(6);
    let skew_ok = now + MAX_CLOCK_SKEW;
    let far_future = now + MAX_CLOCK_SKEW + ChronoDuration::seconds(1);

    let mut acc = SpotlightAccumulator::new(now);
    assert!(!acc.has_records());

    // Open record with exposure No, then duplicate ID ignored.
    assert!(acc.push(
        "v-1",
        Some("AID-1"),
        Some("open"),
        Some(valid_created),
        Some(valid_updated),
        Some("srv-1.corp"),
        Some("Linux"),
        Some("No"),
    ));
    assert!(acc.has_records());
    assert!(acc.push(
        " v-1 ",
        Some("AID-1"),
        Some("open"),
        Some(far_future),
        Some(far_future),
        Some("srv-1.corp"),
        Some("Windows"),
        Some("Yes"),
    ));

    // Reopen record for same host with Pending exposure + valid +2m clock skew -> merges Pending > No.
    assert!(acc.push(
        "v-2",
        Some("aid-1"),
        Some("reopen"),
        Some(valid_created),
        Some(skew_ok),
        Some("ignored-second-hostname"),
        Some("IgnoredSecondPlatform"),
        Some("Pending"),
    ));

    // Closed record with far-future updated_timestamp -> increments future_timestamp_records,
    // does NOT fold far_future into newest_updated_timestamp, still merges host exposure.
    assert!(acc.push(
        "v-3",
        Some("aid-2"),
        Some("closed"),
        Some(valid_created),
        Some(far_future),
        Some("edge.corp"),
        Some("Linux"),
        Some("Yes"),
    ));

    // Expired record with fresher timestamp and Yes exposure -> MUST NOT update timestamps or host_exposures.
    assert!(acc.push(
        "v-4",
        Some("aid-expired"),
        Some("expired"),
        Some(now),
        Some(now),
        Some("decomm.corp"),
        Some("Windows"),
        Some("Yes"),
    ));

    // Unknown status record -> MUST NOT update timestamps, MUST still merge host_info.internet_exposure.
    assert!(acc.push(
        "v-5",
        Some("aid-unknown"),
        Some("suppressed"),
        Some(now),
        Some(now),
        Some("mystery.corp"),
        Some("Mac"),
        Some("Pending"),
    ));

    // Hostname-only record (no aid) -> keyed by normalized hostname.
    assert!(acc.push(
        "v-6",
        None,
        Some("open"),
        Some(valid_created),
        Some(valid_updated),
        Some("NoAid.Corp."),
        Some("Linux"),
        Some("unexpected-value"),
    ));

    let summary = acc.finish();
    assert_eq!(summary.evaluated_records, 6);
    assert_eq!(summary.open_records, 3);
    assert_eq!(summary.closed_records, 1);
    assert_eq!(summary.expired_records, 1);
    assert_eq!(summary.unknown_status_records, 1);
    assert_eq!(summary.future_timestamp_records, 1);
    assert_eq!(summary.newest_updated_timestamp, Some(skew_ok));
    assert_eq!(summary.newest_created_timestamp, Some(valid_created));
    assert_eq!(summary.host_exposures.len(), 4);
    assert!(
        summary
            .host_exposures
            .iter()
            .all(|h| h.aid.as_deref() != Some("aid-expired"))
    );

    let aid1 = summary
        .host_exposures
        .iter()
        .find(|h| h.aid.as_deref() == Some("aid-1"))
        .unwrap();
    assert_eq!(aid1.hostname.as_deref(), Some("srv-1.corp"));
    assert_eq!(aid1.platform.as_deref(), Some("Linux"));
    assert_eq!(
        aid1.internet_exposure,
        Some(SpotlightExposureClaim::Pending)
    );

    let aid_unknown = summary
        .host_exposures
        .iter()
        .find(|h| h.aid.as_deref() == Some("aid-unknown"))
        .unwrap();
    assert_eq!(
        aid_unknown.internet_exposure,
        Some(SpotlightExposureClaim::Pending)
    );

    let no_aid = summary
        .host_exposures
        .iter()
        .find(|h| h.aid.is_none())
        .unwrap();
    assert_eq!(
        no_aid.internet_exposure,
        Some(SpotlightExposureClaim::Unknown)
    );

    // `summarize_spotlight` and `Inputs::has_spotlight_records` reflect summary records.
    let mut inputs = Inputs::empty(now);
    assert!(!inputs.has_spotlight_records());
    inputs.spotlight_summary = Some(summary);
    assert!(inputs.has_spotlight_records());

    let empty_summary = summarize_spotlight(&[], now).unwrap();
    assert_eq!(empty_summary.evaluated_records, 0);
    let single = summarize_spotlight(
        &[SpotlightVulnerability {
            id: "v-mem".to_owned(),
            aid: Some("aid-mem".to_owned()),
            status: Some("open".to_owned()),
            created_timestamp: Some(valid_created),
            updated_timestamp: Some(valid_updated),
            cve_id: None,
            cve_severity: None,
            hostname: Some("mem.corp".to_owned()),
            platform_name: Some("Linux".to_owned()),
            internet_exposure: Some("Yes".to_owned()),
        }],
        now,
    )
    .unwrap();
    assert_eq!(single.evaluated_records, 1);
    assert_eq!(single.open_records, 1);
    assert_eq!(
        single.host_exposures[0].internet_exposure,
        Some(SpotlightExposureClaim::Yes)
    );

    // Optional NetScan non-401 errors must not degrade health when require_network_scans == false,
    // while 401 Authentication still revokes health.
    for non_auth in [
        SourceError::Unavailable,
        SourceError::RateLimited,
        SourceError::PaginationGap,
        SourceError::InvalidResponse,
        SourceError::ScopeDenied,
    ] {
        let mut opt = Inputs::empty(now);
        opt.netscan_error = Some(non_auth);
        let optional_health = rules::run_health(&opt, None, false);
        assert_eq!(optional_health.state, HealthState::Verified, "{non_auth:?}");
        assert_eq!(optional_health.reason, None, "{non_auth:?}");

        let required_health = rules::run_health(&opt, None, true);
        assert_eq!(required_health.state, HealthState::Degraded, "{non_auth:?}");
    }
    let mut auth_err = Inputs::empty(now);
    auth_err.netscan_error = Some(SourceError::Authentication);
    let revoked = rules::run_health(&auth_err, None, false);
    assert_eq!(revoked.state, HealthState::Revoked);
    assert_eq!(revoked.reason, None);
}
