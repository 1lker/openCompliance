//! The Rippling collection and rule against a synthetic company. No test calls Rippling.

use std::collections::{BTreeMap, BTreeSet};

use axum::http::StatusCode;
use chrono::{Duration, NaiveDate, TimeZone, Utc};
use open_compliance_connectors::device_roster;
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use serde_json::json;

use super::{
    Config, Failure,
    client::{Rippling, Token, retry_after},
    observe,
    rules::{
        self, DEPARTMENTS_SCOPE, DEVICES_SCOPE, Device, Inputs, MAX_DAYS_SINCE_MDM_SYNC, Outcome,
        PARAMETERS, PLATFORMS_IN_SCOPE, PLATFORMS_PARAMETER, Parameters, Receipt,
        SYNC_WINDOW_PARAMETER, SourceError, Standing, WORKERS_SCOPE, assess,
    },
    test_support::{
        ANA, BEN, CLEO, ENCRYPTED, FakeRippling, NULL_STATE, PHONE, Page, STALE_SYNC, TOKEN,
        UNENCRYPTED, UNMANAGED, device, listing, parameters, settings_from, test_settings,
        token_file, worker,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
    hr_roster::Status,
    test_settings::{Settings, State as SettingState, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

async fn collect(fake: &FakeRippling, parameters: Parameters) -> super::Collected {
    let (_directory, file) = token_file();
    let config = Config {
        workspace: WORKSPACE.to_owned(),
        token_file: file,
        rippling: client(fake, std::time::Duration::from_millis(1)),
    };
    observe(&config, &settings_from(&parameters), super::deadline()).await
}

fn standings(receipt: &Receipt) -> BTreeMap<String, Standing> {
    receipt
        .assessment
        .devices
        .iter()
        .map(|device| (device.device_id.clone(), device.standing))
        .collect()
}

#[tokio::test]
async fn each_device_case_gives_its_stated_standing_and_an_unencrypted_computer_fails_the_check() {
    let fake = FakeRippling::start().await;
    let collected = collect(&fake, parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(
        standings(receipt),
        BTreeMap::from([
            (ENCRYPTED.to_owned(), Standing::Encrypted),
            (UNENCRYPTED.to_owned(), Standing::NotEncrypted),
            (NULL_STATE.to_owned(), Standing::EncryptionUnknown),
            (STALE_SYNC.to_owned(), Standing::SyncStale),
            (UNMANAGED.to_owned(), Standing::OutOfScope),
            (PHONE.to_owned(), Standing::OutOfScope),
        ])
    );
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        (
            receipt.assessment.in_scope,
            receipt.assessment.encrypted,
            receipt.assessment.not_encrypted,
            receipt.assessment.undecided
        ),
        (4, 1, 1, 2)
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    let unencrypted = receipt
        .assessment
        .devices
        .iter()
        .find(|device| device.device_id == UNENCRYPTED)
        .unwrap();
    assert_eq!(
        unencrypted.worker_email.as_deref(),
        Some("ben@northwind.example")
    );
}

#[tokio::test]
async fn every_computer_in_scope_encrypted_and_recently_synced_passes() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(receipt.assessment.coverage, CoverageState::Complete);
}

#[tokio::test]
async fn a_null_state_or_a_stale_sync_alone_is_insufficient_evidence() {
    for (id, encrypted, days) in [(NULL_STATE, None, 1), (STALE_SYNC, Some(true), 30)] {
        let fake = FakeRippling::start().await;
        fake.set(
            "/devices/?limit=100",
            vec![Page::ok(listing(
                vec![
                    device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA),
                    device(id, "MACOS", encrypted, Some(days), ANA),
                ],
                None,
            ))],
        );
        let receipt = collect(&fake, parameters()).await.receipt;
        assert_eq!(
            receipt.assessment.outcome,
            Outcome::InsufficientEvidence,
            "{id}"
        );
        assert_eq!(receipt.assessment.undecided, 1, "{id}");
    }
}

#[tokio::test]
async fn an_unset_parameter_leaves_the_check_undecided_and_names_the_parameter() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let no_platforms = Parameters {
        platforms: None,
        ..parameters()
    };
    let collected = collect(&fake, no_platforms).await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.assessment.missing_parameters, [PLATFORMS_PARAMETER]);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(standings(receipt)[ENCRYPTED], Standing::NotDecided);
    let check = rules::result(
        WORKSPACE,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(
        check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(check.blocking_settings(), [PLATFORMS_IN_SCOPE.key]);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert!(super::run_complete(&collected, &check));
    let verified = portable::export(WORKSPACE, &check)
        .unwrap()
        .replay_judged([rules::RULE, rules::RULE_V1], &[rules::JUDGE])
        .unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence.contract());

    let no_window = Parameters {
        max_days_since_mdm_sync: None,
        ..parameters()
    };
    let collected = collect(&fake, no_window).await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.missing_parameters,
        [SYNC_WINDOW_PARAMETER]
    );
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    let check = rules::result(
        WORKSPACE,
        &receipt.inputs,
        &receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert_eq!(check.blocking_settings(), [MAX_DAYS_SINCE_MDM_SYNC.key]);
    assert!(super::run_complete(&collected, &check));

    // Both parameters unset on a healthy run still keep the run complete while naming both keys;
    // adding a real provider gap marks the run incomplete.
    let all_unset = collect(&fake, Parameters::default()).await;
    let all_unset_check = rules::result(
        WORKSPACE,
        &all_unset.receipt.inputs,
        &all_unset.receipt.assessment,
        &all_unset.settings,
        all_unset.started_at,
    );
    assert_eq!(
        all_unset_check.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        all_unset_check.blocking_settings(),
        [PLATFORMS_IN_SCOPE.key, MAX_DAYS_SINCE_MDM_SYNC.key]
    );
    assert!(super::run_complete(&all_unset, &all_unset_check));

    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let denied = collect(&fake, Parameters::default()).await;
    let denied_check = rules::result(
        WORKSPACE,
        &denied.receipt.inputs,
        &denied.receipt.assessment,
        &denied.settings,
        denied.started_at,
    );
    assert!(!super::run_complete(&denied, &denied_check));
}

#[tokio::test]
async fn a_worker_listing_that_ends_early_is_insufficient_evidence_never_a_pass_on_those_seen() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)],
    );
    let collected = collect(&fake, parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(
        receipt.inputs.workers_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(receipt.inputs.workers.len(), 2);
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert!(rules::roster(&receipt.inputs).people.is_empty());
    assert_eq!(receipt.assessment.coverage, CoverageState::Partial);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::PaginationGap]
    );
    let roster = rules::roster(&receipt.inputs);
    assert!(!roster.complete);
    let day = |value: &str| value.parse::<NaiveDate>().unwrap();
    assert_eq!(
        roster.joiners_and_leavers(day("2026-01-01"), day("2026-12-31")),
        None
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
}

#[tokio::test]
async fn a_device_listing_with_a_next_link_to_another_origin_is_not_followed() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            Some("https://elsewhere.example/devices/?cursor=2".to_owned()),
        ))],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(
        receipt.inputs.devices_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn a_denied_scope_is_named_and_leaves_the_check_insufficient() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        "/departments/?limit=100",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    let collected = collect(&fake, parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(
        receipt.inputs.missing_scopes,
        [DEPARTMENTS_SCOPE, DEVICES_SCOPE]
    );
    assert!(
        !receipt
            .inputs
            .missing_scopes
            .contains(&WORKERS_SCOPE.to_owned())
    );
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    assert!(!rules::roster(&receipt.inputs).complete);
    assert_eq!(collected.health.state, HealthState::Degraded);
}

#[tokio::test]
async fn a_revoked_token_reads_nothing_and_revokes_the_connection_health() {
    let fake = FakeRippling::start().await;
    fake.revoke();
    let collected = collect(&fake, parameters()).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(fake.hits("/devices/?limit=100"), 0);
}

#[tokio::test]
async fn an_unreadable_token_file_reads_nothing() {
    let fake = FakeRippling::start().await;
    let directory = tempfile::tempdir().unwrap();
    let config = Config::fixture(
        WORKSPACE,
        fake.origin.clone(),
        directory.path().join("missing"),
    );
    let collected = observe(&config, &test_settings(), super::deadline()).await;
    assert_eq!(collected.failure, Some(Failure::TokenUnreadable));
    assert_eq!(fake.hits("/workers/?limit=100"), 0);
}

#[tokio::test]
async fn a_rate_limit_is_waited_out_for_retry_after_and_one_without_it_stops_the_listing() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let devices = vec![
        Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
        Page::ok(listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            None,
        )),
    ];
    fake.set("/devices/?limit=100", devices);
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.hits("/devices/?limit=100"), 2);

    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.inputs.devices_error, Some(SourceError::RateLimited));
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::RateLimit]
    );
}

#[tokio::test]
async fn the_roster_holds_every_worker_with_status_dates_and_department_and_no_personal_data() {
    let fake = FakeRippling::start().await;
    let receipt = collect(&fake, parameters()).await.receipt;
    let roster = rules::roster(&receipt.inputs);
    assert!(roster.complete);
    assert_eq!(roster.people.len(), 4);
    let cleo = roster
        .people
        .iter()
        .find(|person| person.id == CLEO)
        .unwrap();
    assert_eq!(cleo.status, Status::Leaver);
    assert_eq!(cleo.end_date, Some("2026-02-27".parse().unwrap()));
    assert_eq!(cleo.department.as_deref(), Some("Engineering"));
    let day = |value: &str| value.parse::<NaiveDate>().unwrap();
    let listed = roster
        .joiners_and_leavers(day("2026-01-01"), day("2026-03-31"))
        .unwrap();
    assert_eq!(listed.joiners.len(), 1);
    assert_eq!(listed.leavers[0].id, CLEO);
    let stored = serde_json::to_string(&receipt).unwrap();
    for secret in [
        TOKEN,
        "never-read@example.com",
        "1990-01-01",
        "must-never-be-read",
    ] {
        assert!(!stored.contains(secret), "{secret}");
    }
}

#[tokio::test]
async fn a_stored_receipt_replays_offline_to_the_outcome_it_recorded() {
    let fake = FakeRippling::start().await;
    let passing = FakeRippling::start().await;
    passing.only_encrypted();
    let mut recorded = BTreeSet::new();
    for (fake, parameters) in [
        (&fake, parameters()),
        (&fake, Parameters::default()),
        (&passing, parameters()),
    ] {
        let receipt = collect(fake, parameters).await.receipt;
        recorded.insert(receipt.assessment.outcome.as_str());
        let mut stored: Receipt =
            serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
        // Replay decides from the inputs, never from the outcome the receipt states.
        stored.assessment.outcome = match receipt.assessment.outcome {
            Outcome::Passed => Outcome::Failed,
            Outcome::Failed | Outcome::InsufficientEvidence => Outcome::Passed,
        };
        assert_eq!(stored.replay(), Some(receipt.assessment.outcome));
        stored.assessment.outcome = receipt.assessment.outcome;
        let started = receipt.inputs.observed_at;
        let check = rules::result(
            WORKSPACE,
            &stored.inputs,
            &stored.assessment,
            &settings_from(&stored.inputs.parameters),
            started,
        );
        assert_eq!(
            rules::Outcome::from_contract(check.outcome()),
            receipt.assessment.outcome
        );
        let verified = portable::export(WORKSPACE, &check)
            .unwrap()
            .replay_judged([rules::RULE], &[rules::JUDGE])
            .unwrap();
        assert_eq!(verified.outcome, check.outcome());
        assert_eq!(verified.settings.len(), 2);
    }
    assert_eq!(
        recorded,
        BTreeSet::from(["passed", "failed", "insufficient_evidence"])
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    let mut v1 = receipt.clone();
    v1.rule_version = rules::RULE_V1_VERSION.to_owned();
    assert_eq!(v1.replay(), Some(receipt.assessment.outcome));
    let mut unknown = receipt.clone();
    unknown.rule_version = "rippling.device-disk-encryption@0".to_owned();
    assert_eq!(unknown.replay(), None);
}

fn settings(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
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

#[test]
fn deployment_settings_only_read_workspace_and_token_file_and_ignore_removed_parameter_vars() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let base = [
        ("OPEN_COMPLIANCE_RIPPLING_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            "/run/secrets/rippling",
        ),
    ];
    assert!(
        Config::from_settings(&policy, true, settings(&[]))
            .unwrap()
            .is_none()
    );
    // Removed env vars alone do not configure the connector.
    assert!(
        Config::from_settings(
            &policy,
            true,
            settings(&[
                ("OPEN_COMPLIANCE_RIPPLING_PLATFORMS", "MACOS"),
                ("OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC", "14"),
            ])
        )
        .unwrap()
        .is_none()
    );
    let config = Config::from_settings(&policy, true, settings(&base))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    // Removed env vars are completely ignored even if set to malformed values.
    let mut with_removed = base.to_vec();
    with_removed.push(("OPEN_COMPLIANCE_RIPPLING_PLATFORMS", "LINUX"));
    with_removed.push(("OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC", "0"));
    assert!(
        Config::from_settings(&policy, true, settings(&with_removed))
            .unwrap()
            .is_some()
    );
    assert!(Config::from_settings(&policy, false, settings(&base)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, settings(&base)).is_err());
    let debug = format!("{config:?}");
    assert!(!debug.contains("/run/secrets"));
}

#[test]
fn test_setting_parameters_have_no_default_and_validate_platforms_and_days() {
    assert!(PLATFORMS_IN_SCOPE.default.is_none());
    assert!(MAX_DAYS_SINCE_MDM_SYNC.default.is_none());
    let unset = Settings::defaults(PARAMETERS.parameters);
    assert!(unset.conforms(PARAMETERS.parameters));
    assert_eq!(
        Parameters::from_settings(&unset),
        Parameters {
            platforms: None,
            max_days_since_mdm_sync: None,
        }
    );
    assert!(!Parameters::from_settings(&unset).decided());
    assert_eq!(
        Parameters::from_settings(&unset).missing(),
        [PLATFORMS_PARAMETER, SYNC_WINDOW_PARAMETER]
    );

    assert!(PLATFORMS_IN_SCOPE.accepts(&SettingValue::Names {
        names: vec![
            "windows".into(),
            "MACOS".into(),
            "iOS".into(),
            "iPadOS".into()
        ],
    }));
    assert!(!PLATFORMS_IN_SCOPE.accepts(&SettingValue::Names {
        names: vec!["LINUX".into()],
    }));
    assert!(!PLATFORMS_IN_SCOPE.accepts(&SettingValue::Names {
        names: vec!["  ".into()],
    }));
    assert!(!PLATFORMS_IN_SCOPE.accepts(&SettingValue::Days { days: 7 }));
    assert_eq!(
        PLATFORMS_IN_SCOPE.normalized(SettingValue::Names {
            names: vec![" Windows ".into(), "MACOS".into(), "macos".into()],
        }),
        SettingValue::Names {
            names: vec!["macos".into(), "windows".into()],
        }
    );

    assert!(MAX_DAYS_SINCE_MDM_SYNC.accepts(&SettingValue::Days { days: 0 }));
    assert!(MAX_DAYS_SINCE_MDM_SYNC.accepts(&SettingValue::Days { days: 14 }));
    assert!(!MAX_DAYS_SINCE_MDM_SYNC.accepts(&SettingValue::Names { names: vec![] }));

    let none_platforms = Settings::defaults(PARAMETERS.parameters)
        .with(
            PLATFORMS_IN_SCOPE.key,
            SettingValue::Names { names: vec![] },
        )
        .with(MAX_DAYS_SINCE_MDM_SYNC.key, SettingValue::Days { days: 7 });
    assert!(none_platforms.conforms(PARAMETERS.parameters));
    assert_eq!(
        none_platforms.get(PLATFORMS_IN_SCOPE.key).unwrap().state,
        SettingState::None
    );
    let parsed = Parameters::from_settings(&none_platforms);
    assert_eq!(parsed.platforms, Some(Vec::new()));
    assert!(!parsed.decided());
    assert_eq!(
        assess(&read(vec![computer("encrypted")], parsed)).outcome,
        Outcome::InsufficientEvidence
    );
}

fn exported_for(
    rule: crate::connector_contract::RuleIdentity,
    document: serde_json::Value,
) -> portable::Bundle {
    let mut canonical = document.clone();
    canonical.sort_all_objects();
    let digest = open_compliance_google_workspace::portable::digest(
        &serde_json::to_vec(&canonical).unwrap(),
    );
    let hex = digest.strip_prefix("sha256:").unwrap();
    portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{hex}", rule.check_prefix),
        record: document,
    }
}

#[test]
fn recorded_check_replays_from_its_recorded_settings_and_refuses_tampering() {
    let mut unencrypted = computer("win-unencrypted");
    unencrypted.platform = Some("WINDOWS".to_owned());
    unencrypted.is_encrypted = Some(false);
    let mut stale = computer("mac-stale");
    stale.last_mdm_sync_at = Some(Utc::now() - Duration::days(15));
    let devices = vec![computer("mac-encrypted"), unencrypted, stale];

    let mac_and_win = test_settings();
    let only_mac_30_days = Settings::defaults(PARAMETERS.parameters)
        .with(
            PLATFORMS_IN_SCOPE.key,
            PLATFORMS_IN_SCOPE.normalized(SettingValue::Names {
                names: vec!["MACOS".into()],
            }),
        )
        .with(MAX_DAYS_SINCE_MDM_SYNC.key, SettingValue::Days { days: 30 });
    let only_mac_0_days = Settings::defaults(PARAMETERS.parameters)
        .with(
            PLATFORMS_IN_SCOPE.key,
            PLATFORMS_IN_SCOPE.normalized(SettingValue::Names {
                names: vec!["MACOS".into()],
            }),
        )
        .with(MAX_DAYS_SINCE_MDM_SYNC.key, SettingValue::Days { days: 0 });
    let none_platforms = Settings::defaults(PARAMETERS.parameters)
        .with(
            PLATFORMS_IN_SCOPE.key,
            SettingValue::Names { names: vec![] },
        )
        .with(MAX_DAYS_SINCE_MDM_SYNC.key, SettingValue::Days { days: 30 });
    let unset = Settings::defaults(PARAMETERS.parameters);

    let rules = [rules::RULE, rules::RULE_V1];
    let judges = [rules::JUDGE];

    for (current, expected) in [
        (&mac_and_win, Outcome::Failed),
        (&only_mac_30_days, Outcome::Passed),
        (&only_mac_0_days, Outcome::InsufficientEvidence),
        (&none_platforms, Outcome::InsufficientEvidence),
        (&unset, Outcome::InsufficientEvidence),
    ] {
        let inputs = read(devices.clone(), Parameters::from_settings(current));
        let assessment = assess(&inputs);
        assert_eq!(assessment.outcome, expected, "{current:?}");
        let check = rules::result(WORKSPACE, &inputs, &assessment, current, inputs.observed_at);
        let verified = portable::export(WORKSPACE, &check)
            .unwrap()
            .replay_judged(rules, &judges)
            .unwrap();
        assert_eq!(verified.outcome, expected.contract(), "{current:?}");
        assert_eq!(verified.settings, current.all(), "{current:?}");
    }

    // Tampering with recorded settings so they would give another outcome fails replay.
    let inputs = read(devices.clone(), Parameters::from_settings(&mac_and_win));
    let assessment = assess(&inputs);
    let check = rules::result(
        WORKSPACE,
        &inputs,
        &assessment,
        &mac_and_win,
        inputs.observed_at,
    );
    let base_record = portable::export(WORKSPACE, &check).unwrap().record;

    let mut swapped_settings = base_record.clone();
    swapped_settings["settings"] = serde_json::to_value(only_mac_30_days.all()).unwrap();
    assert!(
        exported_for(rules::RULE, swapped_settings)
            .replay_judged(rules, &judges)
            .is_err()
    );

    // Unnormalized case, invalid platform name, wrong label, bogus default, or missing judged fail.
    let mut unnormalized = base_record.clone();
    unnormalized["settings"][0]["value"]["names"] = json!(["MACOS", "WINDOWS"]);
    assert!(
        exported_for(rules::RULE, unnormalized)
            .replay_judged(rules, &judges)
            .is_err()
    );

    let mut invalid_platform = base_record.clone();
    invalid_platform["settings"][0]["value"]["names"] = json!(["linux"]);
    assert!(
        exported_for(rules::RULE, invalid_platform)
            .replay_judged(rules, &judges)
            .is_err()
    );

    let mut wrong_label = base_record.clone();
    wrong_label["settings"][0]["label"] = json!("Wrong");
    assert!(
        exported_for(rules::RULE, wrong_label)
            .replay_judged(rules, &judges)
            .is_err()
    );

    let mut bogus_default = base_record.clone();
    bogus_default["settings"][1] = json!({
        "key": MAX_DAYS_SINCE_MDM_SYNC.key,
        "label": MAX_DAYS_SINCE_MDM_SYNC.label,
        "state": "default",
        "value": {"kind": "days", "days": 7},
        "source": "invented",
        "version": "1",
    });
    assert!(
        exported_for(rules::RULE, bogus_default)
            .replay_judged(rules, &judges)
            .is_err()
    );

    let mut missing_judged = base_record.clone();
    missing_judged.as_object_mut().unwrap().remove("judged");
    assert!(
        exported_for(rules::RULE, missing_judged)
            .replay_judged(rules, &judges)
            .is_err()
    );

    let mut inconsistent_judged = base_record.clone();
    inconsistent_judged["judged"] = json!({
        "unknownPlatform": 0,
        "platforms": {
            "MACOS": {
                "encrypted": 1,
                "oldestEncryptedSyncAt": null,
                "notEncrypted": 0,
                "newestNotEncryptedSyncAt": null,
                "undecided": 0
            }
        }
    });
    assert!(
        exported_for(rules::RULE, inconsistent_judged)
            .replay_judged(rules, &judges)
            .is_err()
    );

    // An earlier @1 record without settings or judged inputs still replays; one with judged does not.
    assert_eq!(rules::RULE.version, "rippling.device-disk-encryption@2");
    let mut v1_record = base_record.clone();
    v1_record["rule"]["version"] = json!(rules::RULE_V1_VERSION);
    v1_record.as_object_mut().unwrap().remove("settings");
    v1_record.as_object_mut().unwrap().remove("judged");
    assert_eq!(
        exported_for(rules::RULE_V1, v1_record.clone())
            .replay_judged(rules, &judges)
            .unwrap()
            .outcome,
        Outcome::Failed.contract()
    );
    v1_record["judged"] = base_record["judged"].clone();
    assert!(
        exported_for(rules::RULE_V1, v1_record)
            .replay_judged(rules, &judges)
            .is_err()
    );
}

/// A managed, active macOS computer that reports its disk encrypted and synced a day ago.
fn computer(id: &str) -> Device {
    Device {
        id: id.to_owned(),
        serial_number: Some(format!("SN-{id}")),
        platform: Some("MACOS".to_owned()),
        os_name: Some("macOS".to_owned()),
        os_version: Some("15.1".to_owned()),
        worker_id: None,
        mdm_provider: Some("RIPPLING".to_owned()),
        lifecycle_state: Some("ACTIVE".to_owned()),
        is_managed: Some(true),
        is_encrypted: Some(true),
        last_mdm_sync_at: Some(Utc::now() - Duration::days(1)),
        last_checkin_at: None,
    }
}

fn read(devices: Vec<Device>, parameters: Parameters) -> Inputs {
    Inputs {
        observed_at: Utc::now(),
        parameters,
        missing_scopes: Vec::new(),
        workers: Vec::new(),
        workers_error: None,
        departments: Vec::new(),
        departments_error: None,
        devices,
        devices_error: None,
    }
}

fn standings_of(inputs: &Inputs) -> BTreeMap<String, Standing> {
    assess(inputs)
        .devices
        .iter()
        .map(|device| (device.device_id.clone(), device.standing))
        .collect()
}

#[test]
fn only_what_rippling_states_excludes_a_device_and_an_empty_field_leaves_it_undecided() {
    let with = |id: &str, change: fn(&mut Device)| {
        let mut device = computer(id);
        change(&mut device);
        device
    };
    let undecided = vec![
        computer("encrypted"),
        with("no-lifecycle", |device| {
            device.lifecycle_state = None;
            device.is_encrypted = Some(false);
        }),
        with("no-platform", |device| device.platform = None),
        with("unknown-platform", |device| {
            device.platform = Some("CHROMEOS".to_owned());
        }),
        with("no-management", |device| device.is_managed = None),
        with("never-synced", |device| device.last_mdm_sync_at = None),
    ];
    let excluded = vec![
        with("retired", |device| {
            device.lifecycle_state = Some("DECOMMISSIONED".to_owned());
            device.is_managed = None;
        }),
        with("phone", |device| {
            device.platform = Some("IOS".to_owned());
            device.is_managed = None;
        }),
        with("unmanaged", |device| {
            device.is_managed = Some(false);
            device.lifecycle_state = None;
            device.platform = None;
        }),
    ];
    let mut all = undecided.clone();
    all.extend(excluded.clone());
    let inputs = read(all, parameters());
    assert_eq!(
        standings_of(&inputs),
        BTreeMap::from([
            ("encrypted".to_owned(), Standing::Encrypted),
            ("no-lifecycle".to_owned(), Standing::LifecycleUnknown),
            ("no-platform".to_owned(), Standing::PlatformUnknown),
            ("unknown-platform".to_owned(), Standing::PlatformUnknown),
            ("no-management".to_owned(), Standing::ManagementUnknown),
            ("never-synced".to_owned(), Standing::SyncStale),
            ("retired".to_owned(), Standing::OutOfScope),
            ("phone".to_owned(), Standing::OutOfScope),
            ("unmanaged".to_owned(), Standing::OutOfScope),
        ])
    );
    let assessment = assess(&inputs);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        (
            assessment.in_scope,
            assessment.encrypted,
            assessment.undecided
        ),
        (6, 1, 5)
    );

    let mut passing = vec![computer("encrypted")];
    passing.extend(excluded);
    let assessment = assess(&read(passing, parameters()));
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.in_scope, 1);
}

#[test]
fn an_unset_parameter_decides_no_device_even_one_that_reports_its_disk_not_encrypted() {
    let mut unencrypted = computer("unencrypted");
    unencrypted.is_encrypted = Some(false);
    for parameters in [
        Parameters {
            platforms: None,
            ..parameters()
        },
        Parameters {
            max_days_since_mdm_sync: None,
            ..parameters()
        },
        Parameters::default(),
    ] {
        let inputs = read(
            vec![computer("encrypted"), unencrypted.clone()],
            parameters.clone(),
        );
        let assessment = assess(&inputs);
        assert_eq!(
            assessment.outcome,
            Outcome::InsufficientEvidence,
            "{parameters:?}"
        );
        assert_eq!(assessment.not_encrypted, 0, "{parameters:?}");
        assert!(
            standings_of(&inputs)
                .values()
                .all(|standing| *standing == Standing::NotDecided),
            "{parameters:?}"
        );
    }
}

#[test]
fn a_device_that_reports_no_encryption_with_an_old_sync_is_undecided() {
    let mut stale = computer("stale");
    stale.is_encrypted = Some(false);
    stale.last_mdm_sync_at = Some(Utc::now() - Duration::days(30));
    let inputs = read(vec![computer("encrypted"), stale], parameters());
    assert_eq!(standings_of(&inputs)["stale"], Standing::SyncStale);
    assert_eq!(assess(&inputs).outcome, Outcome::InsufficientEvidence);
}

#[test]
fn no_device_in_scope_is_insufficient_evidence() {
    let mut phone = computer("phone");
    phone.platform = Some("IOS".to_owned());
    let assessment = assess(&read(vec![phone], parameters()));
    assert_eq!(assessment.in_scope, 0);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn a_field_the_token_owner_cannot_see_stops_its_listing_and_an_unread_one_does_not() {
    let hiding = |fields: serde_json::Value| {
        let mut page = listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            None,
        );
        page["__meta"]["redacted_fields"] = fields;
        page
    };
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(hiding(json!(["is_encrypted"])))],
    );
    let collected = collect(&fake, parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(
        receipt.inputs.devices_error,
        Some(SourceError::FieldsRedacted)
    );
    assert!(receipt.inputs.devices.is_empty());
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);

    // A path that ends in a field the roster reads hides it too, on a later page as well.
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let mut later = listing(
        vec![worker(
            CLEO,
            "TERMINATED",
            "2024-06-01",
            Some("2026-02-27"),
            "cleo@northwind.example",
        )],
        None,
    );
    later["__meta"]["redacted_fields"] = json!(["results.end_date"]);
    fake.set("/workers/?limit=100&cursor=page-2", vec![Page::ok(later)]);
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(
        receipt.inputs.workers_error,
        Some(SourceError::FieldsRedacted)
    );
    assert_eq!(receipt.inputs.workers.len(), 2);
    let roster = rules::roster(&receipt.inputs);
    assert!(!roster.complete);
    assert!(roster.people.is_empty());

    // A hidden field the connector never reads leaves the listing whole.
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(hiding(json!(["recovery_key", "compensation"])))],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.inputs.devices_error, None);
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
}

const WORKERS_PATH: &str = "/workers/?limit=100";
const DEPARTMENTS_PATH: &str = "/departments/?limit=100";
const DEVICES_PATH: &str = "/devices/?limit=100";

/// A hidden field the record cannot be decoded without, or with a placeholder of another type,
/// still ends its listing as hidden: the page names it, so it is read before any record is.
#[tokio::test]
async fn a_hidden_field_ends_its_listing_as_hidden_whatever_shape_its_record_gives_it() {
    let cases = [
        (
            DEPARTMENTS_PATH,
            json!({"id": "dep-eng", "name": null}),
            "name",
        ),
        (WORKERS_PATH, json!({"id": ANA, "status": null}), "status"),
        (
            WORKERS_PATH,
            json!({"id": ANA, "status": "ACTIVE", "start_date": ""}),
            "start_date",
        ),
        (
            DEVICES_PATH,
            json!({"id": ENCRYPTED, "is_encrypted": ""}),
            "is_encrypted",
        ),
        (
            DEVICES_PATH,
            json!({"id": ENCRYPTED, "last_mdm_sync_at": ""}),
            "last_mdm_sync_at",
        ),
    ];
    for (path, record, field) in cases {
        let error = |inputs: &Inputs| match path {
            WORKERS_PATH => inputs.workers_error,
            DEPARTMENTS_PATH => inputs.departments_error,
            _ => inputs.devices_error,
        };
        let mut hiding = listing(vec![record.clone()], None);
        hiding["__meta"]["redacted_fields"] = json!([field]);
        let fake = FakeRippling::start().await;
        fake.set(path, vec![Page::ok(hiding)]);
        let collected = collect(&fake, parameters()).await;
        assert_eq!(
            error(&collected.receipt.inputs),
            Some(SourceError::FieldsRedacted),
            "{path} {field}"
        );
        assert_eq!(collected.health.state, HealthState::Degraded);
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::MissingPermission)
        );
        assert!(
            rules::granted(&collected.receipt.inputs)
                .iter()
                .all(|(_, granted)| *granted == Some(true)),
            "{path} {field}"
        );

        // The same record with nothing named as hidden is an answer that is not a page.
        fake.set(path, vec![Page::ok(listing(vec![record], None))]);
        let collected = collect(&fake, parameters()).await;
        assert_eq!(
            error(&collected.receipt.inputs),
            Some(SourceError::InvalidResponse),
            "{path} {field}"
        );
    }
}

#[tokio::test]
async fn a_token_refused_before_anything_was_read_is_revoked_and_a_failed_listing_grants_nothing() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/workers/?limit=100",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    for path in ["/departments/?limit=100", "/devices/?limit=100"] {
        fake.set(path, vec![Page::status(StatusCode::UNAUTHORIZED)]);
    }
    let collected = collect(&fake, parameters()).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);

    let fake = FakeRippling::start().await;
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    fake.set(
        "/departments/?limit=100",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    let collected = collect(&fake, parameters()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        rules::granted(&collected.receipt.inputs),
        [
            (WORKERS_SCOPE, Some(true)),
            (DEPARTMENTS_SCOPE, None),
            (DEVICES_SCOPE, None),
        ]
    );

    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::FORBIDDEN)],
    );
    fake.set(
        "/departments/?limit=100",
        vec![Page::status(StatusCode::SERVICE_UNAVAILABLE)],
    );
    let collected = collect(&fake, parameters()).await;
    assert_eq!(
        rules::granted(&collected.receipt.inputs),
        [
            (WORKERS_SCOPE, Some(true)),
            (DEPARTMENTS_SCOPE, None),
            (DEVICES_SCOPE, Some(false)),
        ]
    );
}

/// A listing that answered, even with no record, read the company: a refusal on another listing
/// is not a refused token, and a run that read in full is never recorded as one that read
/// nothing.
#[tokio::test]
async fn a_listing_that_answered_with_no_records_is_not_a_refusal_whatever_another_listing_says() {
    let all = [WORKERS_PATH, DEPARTMENTS_PATH, DEVICES_PATH];
    for refused in [
        vec![DEPARTMENTS_PATH],
        vec![DEVICES_PATH],
        vec![DEPARTMENTS_PATH, DEVICES_PATH],
    ] {
        let fake = FakeRippling::start().await;
        for path in all {
            let page = if refused.contains(&path) {
                Page::status(StatusCode::UNAUTHORIZED)
            } else {
                Page::ok(listing(Vec::new(), None))
            };
            fake.set(path, vec![page]);
        }
        let collected = collect(&fake, parameters()).await;
        assert_eq!(collected.failure, None, "{refused:?}");
        assert_eq!(collected.health.state, HealthState::Degraded, "{refused:?}");
        // The run read every listing it was allowed to, and records it as it read.
        let inputs = &collected.receipt.inputs;
        assert_eq!(
            rules::roster(inputs).complete,
            !refused.contains(&WORKERS_PATH) && !refused.contains(&DEPARTMENTS_PATH),
            "{refused:?}"
        );
    }

    // Every listing failed and one was refused for the token: nothing was read, and no run that
    // read in full is stored as one.
    let fake = FakeRippling::start().await;
    fake.set(WORKERS_PATH, vec![Page::status(StatusCode::FORBIDDEN)]);
    for path in [DEPARTMENTS_PATH, DEVICES_PATH] {
        fake.set(path, vec![Page::status(StatusCode::UNAUTHORIZED)]);
    }
    let collected = collect(&fake, parameters()).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert!(!rules::roster(&collected.receipt.inputs).complete);
    assert_ne!(
        collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
}

#[tokio::test]
async fn a_record_served_on_two_pages_counts_once_as_last_read() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            Some(fake.link("/devices/?limit=100&cursor=2")),
        ))],
    );
    fake.set(
        "/devices/?limit=100&cursor=2",
        vec![Page::ok(listing(
            vec![
                device(ENCRYPTED, "MACOS", Some(false), Some(1), ANA),
                device("dev-second", "MACOS", Some(true), Some(1), BEN),
            ],
            None,
        ))],
    );
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::ok(listing(
            vec![
                worker(ANA, "ACTIVE", "2023-02-01", None, "ana@northwind.example"),
                worker(
                    CLEO,
                    "TERMINATED",
                    "2024-06-01",
                    Some("2026-02-27"),
                    "cleo@northwind.example",
                ),
            ],
            None,
        ))],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.inputs.devices.len(), 3);
    assert_eq!(
        standings(&receipt),
        BTreeMap::from([
            (ENCRYPTED.to_owned(), Standing::NotEncrypted),
            ("dev-second".to_owned(), Standing::Encrypted),
        ])
    );
    assert_eq!(receipt.assessment.in_scope, 2);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    let check = rules::result(
        WORKSPACE,
        &receipt.inputs,
        &receipt.assessment,
        &test_settings(),
        receipt.inputs.observed_at,
    );
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|observation| observation.key.as_str())
        .collect();
    assert_eq!(
        keys.iter().collect::<BTreeSet<_>>().len(),
        keys.len(),
        "{keys:?}"
    );
    let roster = rules::roster(&receipt.inputs);
    assert_eq!(
        roster
            .people
            .iter()
            .filter(|person| person.id == ANA)
            .count(),
        1
    );
    assert_eq!(roster.people.len(), 3);
}

#[test]
fn a_company_with_many_devices_records_a_result_that_still_exports() {
    let mut devices: Vec<Device> = (0..800)
        .map(|n| computer(&format!("computer-{n:04}")))
        .collect();
    devices[700].is_encrypted = Some(false);
    devices[701].is_encrypted = None;
    let inputs = read(devices, parameters());
    let assessment = assess(&inputs);
    assert_eq!(assessment.in_scope, 800);
    let check = rules::result(
        WORKSPACE,
        &inputs,
        &assessment,
        &test_settings(),
        inputs.observed_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let verified = portable::export(WORKSPACE, &check)
        .unwrap()
        .replay_judged([rules::RULE, rules::RULE_V1], &[rules::JUDGE])
        .unwrap();
    assert_eq!(verified.outcome, Outcome::Failed.contract());
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|observation| observation.key.as_str())
        .filter(|key| key.starts_with("device-"))
        .collect();
    // The device not encrypted and the undecided one are listed before any encrypted device.
    for listed in ["device-computer-0700", "device-computer-0701"] {
        assert!(keys.contains(&listed), "{listed}");
    }
    assert!(keys.len() < 800);
    assert!(
        check
            .observations()
            .iter()
            .any(|observation| observation.key == "devices-not-listed")
    );
}

#[test]
fn retry_after_reads_delay_seconds_and_every_http_date_form() {
    let now = Utc.with_ymd_and_hms(2026, 12, 6, 3, 0, 0).unwrap();
    let five_minutes = std::time::Duration::from_secs(300);
    assert_eq!(retry_after("300", now), Some(five_minutes));
    assert_eq!(
        retry_after("Sun, 06 Dec 2026 03:05:00 GMT", now),
        Some(five_minutes)
    );
    assert_eq!(
        retry_after("Sunday, 06-Dec-26 03:05:00 GMT", now),
        Some(five_minutes)
    );
    assert_eq!(
        retry_after("Sun Dec  6 03:05:00 2026", now),
        Some(five_minutes)
    );
    assert_eq!(
        retry_after("Sun, 06 Dec 2026 02:00:00 GMT", now),
        Some(std::time::Duration::ZERO)
    );
    for unreadable in ["soon", "-5", "", "1.5"] {
        assert_eq!(retry_after(unreadable, now), None, "{unreadable}");
    }
}

#[tokio::test]
async fn a_rate_limit_waits_until_its_http_date_and_a_wait_past_the_deadline_stops_at_once() {
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let target = Utc
        .timestamp_opt(Utc::now().timestamp() + 2, 0)
        .single()
        .unwrap();
    let at = target.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
    fake.set(
        DEVICES_PATH,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", &at),
            Page::ok(listing(
                vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
                None,
            )),
        ],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(fake.hits(DEVICES_PATH), 2);
    let times = fake.hit_times(DEVICES_PATH);
    assert_eq!(times.len(), 2);
    let (first_wall, first_mono) = times[0];
    let (retry_wall, retry_mono) = times[1];
    let remaining = (target - first_wall)
        .to_std()
        .unwrap_or(std::time::Duration::ZERO);
    assert!(
        remaining >= std::time::Duration::from_millis(100),
        "429 arrived too close to or past Retry-After target {at}: remaining {remaining:?}"
    );
    let waited = retry_mono.saturating_duration_since(first_mono);
    assert!(
        waited >= remaining.saturating_sub(std::time::Duration::from_millis(50)),
        "expected retry to wait until {at} (~{remaining:?} after 429), waited {waited:?}"
    );
    assert!(
        retry_wall >= target - Duration::milliseconds(50),
        "expected retry at or after {at}, arrived at {retry_wall}"
    );

    for wait in ["86400", "18446744073709551615"] {
        let fake = FakeRippling::start().await;
        fake.set(
            DEVICES_PATH,
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", wait)],
        );
        let receipt = collect(&fake, parameters()).await.receipt;
        assert_eq!(receipt.inputs.devices_error, Some(SourceError::RateLimited));
        assert_eq!(fake.hits(DEVICES_PATH), 1, "{wait}");
    }
}

/// A Rippling client against `fake` whose backoff counts `unit` instead of seconds.
fn client(fake: &FakeRippling, unit: std::time::Duration) -> Rippling {
    Rippling::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(unit)
}

#[tokio::test]
async fn a_retry_after_that_asks_for_no_wait_is_retried_on_the_backoff_and_stops_at_the_cap() {
    let unit = std::time::Duration::from_millis(1);
    let past = (Utc::now() - Duration::hours(1))
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    for value in ["0", "000", past.as_str()] {
        let fake = FakeRippling::start().await;
        fake.set(
            DEVICES_PATH,
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", value)],
        );
        let token = Token::new(TOKEN).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let started = std::time::Instant::now();
        let read = client(&fake, unit).devices(&token, deadline).await;
        let waited = started.elapsed();
        assert_eq!(read.error, Some(SourceError::RateLimited), "{value}");
        // The read and every retry the cap allows, then it stops.
        assert_eq!(
            fake.hits(DEVICES_PATH),
            BACKOFF_DOUBLINGS as usize + 2,
            "{value}"
        );
        // Each retry waited its step of the backoff: one unit, then double the one before.
        let steps: u32 = (0..=BACKOFF_DOUBLINGS).map(|step| 2u32.pow(step)).sum();
        assert!(waited >= unit * steps, "{value}: waited {waited:?}");
    }
}

#[tokio::test]
async fn a_retry_after_that_cannot_be_read_stops_the_read_as_rate_limited_at_once() {
    let unit = std::time::Duration::from_millis(1);
    for value in [
        "soon",
        "-5",
        "1.5",
        "",
        "99999999999999999999",
        "Sun, 31 Feb 2026 03:05:00 GMT",
    ] {
        let fake = FakeRippling::start().await;
        fake.set(
            DEVICES_PATH,
            vec![Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", value)],
        );
        let token = Token::new(TOKEN).unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let read = client(&fake, unit).devices(&token, deadline).await;
        assert_eq!(read.error, Some(SourceError::RateLimited), "{value:?}");
        assert_eq!(fake.hits(DEVICES_PATH), 1, "{value:?}");
    }
}

#[tokio::test]
async fn a_device_listing_whose_next_link_returns_to_a_page_already_read_stops() {
    let fake = FakeRippling::start().await;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA)],
            Some(fake.link("/devices/?limit=100&cursor=2")),
        ))],
    );
    fake.set(
        "/devices/?limit=100&cursor=2",
        vec![Page::ok(listing(
            vec![device(UNENCRYPTED, "MACOS", Some(true), Some(1), BEN)],
            Some(fake.link("/devices/?limit=100")),
        ))],
    );
    let receipt = collect(&fake, parameters()).await.receipt;
    assert_eq!(
        receipt.inputs.devices_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(receipt.inputs.devices.len(), 2);
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(fake.hits("/devices/?limit=100"), 1);
}

#[test]
fn device_roster_emits_managed_active_devices_sorted_by_id_and_skips_unmanaged_and_inactive() {
    let mut mac = computer("dev-z");
    mac.serial_number = Some("  SN-Z  ".to_owned());
    mac.lifecycle_state = Some(" active ".to_owned());

    let mut win_old = computer("dev-a");
    win_old.platform = Some("MACOS".to_owned());
    win_old.serial_number = Some("OLD-SERIAL".to_owned());

    let mut win_new = computer("dev-a");
    win_new.platform = Some("WINDOWS".to_owned());
    win_new.serial_number = Some("   ".to_owned());

    let mut phone = computer("dev-m");
    phone.platform = Some("IOS".to_owned());

    let mut unknown_platform = computer("dev-u");
    unknown_platform.platform = None;

    let mut unmanaged = computer("dev-unmanaged");
    unmanaged.is_managed = Some(false);
    unmanaged.lifecycle_state = None;

    let mut retired = computer("dev-retired");
    retired.is_managed = None;
    retired.lifecycle_state = Some("DECOMMISSIONED".to_owned());

    let inputs = read(
        vec![
            mac,
            win_old,
            phone,
            unmanaged,
            retired,
            unknown_platform,
            win_new,
        ],
        parameters(),
    );
    let roster = rules::device_roster(&inputs);
    assert!(roster.complete);
    assert_eq!(roster.as_of, inputs.observed_at);

    let ids: Vec<&str> = roster
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    assert_eq!(ids, ["dev-a", "dev-m", "dev-u", "dev-z"]);

    assert_eq!(
        roster.devices[0],
        device_roster::Device {
            id: "dev-a".to_owned(),
            serial_number: None,
            hostname: None,
            entra_device_id: None,
            platform: device_roster::Platform::Windows,
            source_platform: Some("WINDOWS".to_owned()),
        }
    );
    assert_eq!(roster.devices[1].platform, device_roster::Platform::Ios);
    assert_eq!(roster.devices[2].platform, device_roster::Platform::Other);
    assert_eq!(roster.devices[2].source_platform, None);
    assert_eq!(
        roster.devices[3],
        device_roster::Device {
            id: "dev-z".to_owned(),
            serial_number: Some("SN-Z".to_owned()),
            hostname: None,
            entra_device_id: None,
            platform: device_roster::Platform::Macos,
            source_platform: Some("MACOS".to_owned()),
        }
    );

    let computer_ids: Vec<&str> = roster
        .computers()
        .unwrap()
        .into_iter()
        .map(|device| device.id.as_str())
        .collect();
    assert_eq!(computer_ids, ["dev-a", "dev-z"]);
}

#[test]
fn device_roster_is_incomplete_when_device_listing_errored_or_required_fields_are_unknown() {
    let mut errored = read(vec![computer("dev-1")], parameters());
    errored.devices_error = Some(SourceError::PaginationGap);
    let roster = rules::device_roster(&errored);
    assert!(!roster.complete);
    assert!(roster.devices.is_empty());
    assert_eq!(roster.computers(), None);

    type DeviceMutation = fn(&mut Device);
    let cases: [(&str, DeviceMutation); 4] = [
        ("unknown-management", |device| device.is_managed = None),
        ("missing-lifecycle", |device| device.lifecycle_state = None),
        ("blank-lifecycle", |device| {
            device.lifecycle_state = Some("   ".to_owned());
        }),
        ("both-unknown", |device| {
            device.is_managed = None;
            device.lifecycle_state = None;
        }),
    ];
    for (name, mutate) in cases {
        let mut ambiguous = computer("dev-2");
        mutate(&mut ambiguous);
        let inputs = read(vec![computer("dev-1"), ambiguous], parameters());
        let roster = rules::device_roster(&inputs);
        assert!(!roster.complete, "{name}");
        assert!(roster.devices.is_empty(), "{name}");
        assert_eq!(roster.computers(), None, "{name}");
    }
}

#[test]
fn device_roster_stays_complete_when_only_workers_or_departments_failed() {
    let mut inputs = read(vec![computer("dev-1")], parameters());
    inputs.workers_error = Some(SourceError::PaginationGap);
    inputs.departments_error = Some(SourceError::ScopeDenied);
    assert!(!rules::roster(&inputs).complete);

    let roster = rules::device_roster(&inputs);
    assert!(roster.complete);
    assert_eq!(roster.devices.len(), 1);
    assert_eq!(roster.devices[0].id, "dev-1");
}

#[tokio::test]
async fn fake_rippling_collection_produces_complete_device_roster_without_unmanaged_devices() {
    let fake = FakeRippling::start().await;
    let receipt = collect(&fake, parameters()).await.receipt;
    let roster = rules::device_roster(&receipt.inputs);
    assert!(roster.complete);
    let ids: Vec<&str> = roster
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    assert_eq!(ids, [ENCRYPTED, NULL_STATE, PHONE, STALE_SYNC, UNENCRYPTED]);
    let computer_ids: Vec<&str> = roster
        .computers()
        .unwrap()
        .into_iter()
        .map(|device| device.id.as_str())
        .collect();
    assert_eq!(
        computer_ids,
        [ENCRYPTED, NULL_STATE, STALE_SYNC, UNENCRYPTED]
    );
}
