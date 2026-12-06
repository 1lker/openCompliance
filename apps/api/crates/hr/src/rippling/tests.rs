//! The Rippling collection and rule against a synthetic company. No test calls Rippling.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use chrono::NaiveDate;

use super::{
    Config, Failure, observe,
    rules::{
        self, DEPARTMENTS_SCOPE, DEVICES_SCOPE, Outcome, PLATFORMS_PARAMETER, Parameters, Platform,
        Receipt, SYNC_WINDOW_PARAMETER, SourceError, Standing, WORKERS_SCOPE,
    },
    test_support::{
        ANA, CLEO, ENCRYPTED, FakeRippling, NULL_STATE, PHONE, Page, STALE_SYNC, TOKEN,
        UNENCRYPTED, UNMANAGED, device, listing, parameters, token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState},
    hr_roster::Status,
};

const WORKSPACE: &str = "northwind";

async fn collect(fake: &FakeRippling, parameters: Parameters) -> super::Collected {
    let (_directory, file) = token_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file, parameters);
    observe(&config, super::deadline()).await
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
    let receipt = collect(&fake, no_platforms).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.assessment.missing_parameters, [PLATFORMS_PARAMETER]);
    assert_eq!(standings(&receipt)[ENCRYPTED], Standing::NotDecided);

    let no_window = Parameters {
        max_days_since_mdm_sync: None,
        ..parameters()
    };
    let receipt = collect(&fake, no_window).await.receipt;
    assert_eq!(receipt.assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        receipt.assessment.missing_parameters,
        [SYNC_WINDOW_PARAMETER]
    );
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
        parameters(),
    );
    let collected = observe(&config, super::deadline()).await;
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
    for parameters in [parameters(), Parameters::default()] {
        let receipt = collect(&fake, parameters).await.receipt;
        let stored: Receipt =
            serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
        assert_eq!(stored.replay(), Some(receipt.assessment.outcome));
        let started = receipt.inputs.observed_at;
        let check = rules::result(&stored.inputs, &stored.assessment, started);
        assert_eq!(
            rules::Outcome::from_contract(check.outcome()),
            receipt.assessment.outcome
        );
    }
    let receipt = collect(&fake, parameters()).await.receipt;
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
fn the_settings_leave_unset_parameters_undecided_and_refuse_bad_values() {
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
    let config = Config::from_settings(&policy, true, settings(&base))
        .unwrap()
        .unwrap();
    assert_eq!(config.parameters(), &Parameters::default());
    let mut set = base.to_vec();
    set.push(("OPEN_COMPLIANCE_RIPPLING_PLATFORMS", "windows, MACOS,macos"));
    set.push(("OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC", "14"));
    let config = Config::from_settings(&policy, true, settings(&set))
        .unwrap()
        .unwrap();
    assert_eq!(
        config.parameters(),
        &Parameters {
            platforms: Some(vec![Platform::Macos, Platform::Windows]),
            max_days_since_mdm_sync: Some(14),
        }
    );
    for (key, value) in [
        ("OPEN_COMPLIANCE_RIPPLING_PLATFORMS", "LINUX"),
        ("OPEN_COMPLIANCE_RIPPLING_PLATFORMS", " , "),
        ("OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC", "0"),
        ("OPEN_COMPLIANCE_RIPPLING_MAX_DAYS_SINCE_MDM_SYNC", "a week"),
    ] {
        let mut bad = base.to_vec();
        bad.push((key, value));
        assert!(
            Config::from_settings(&policy, true, settings(&bad)).is_err(),
            "{key}={value}"
        );
    }
    assert!(Config::from_settings(&policy, false, settings(&base)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", false, true).unwrap();
    assert!(Config::from_settings(&demo, true, settings(&base)).is_err());
    let debug = format!("{config:?}");
    assert!(!debug.contains("/run/secrets"));
}
