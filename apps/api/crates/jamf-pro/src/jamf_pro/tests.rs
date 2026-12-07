//! Unit and fixture tests for Jamf Pro OAuth2 client credentials, pagination, FileVault and
//! anti-malware evaluation, offline receipt replay, tampering checks, URL validation, and
//! secret/token/recovery-key redaction. No test calls a live Jamf Pro server.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};

use super::{
    Config, Failure,
    client::{ClientSecret, JamfPro},
    observe,
    rules::{
        self, ANTIMALWARE_PARAMETERS, ANTIMALWARE_RULE, APPROVED_ANTIMALWARE_APPLICATIONS,
        APPROVED_APPS_PARAMETER, AntimalwareParameters, AntimalwareStanding, Application, Computer,
        EXCLUDED_COMPUTER_GROUP_IDS, FILEVAULT_PARAMETERS, FILEVAULT_RULE, FileVaultParameters,
        FileVaultStanding, INVENTORY_WINDOW_PARAMETER, Inputs, MAX_DAYS_SINCE_INVENTORY_REPORT,
        Outcome, READ_COMPUTERS_PRIVILEGE, Receipt, SourceError, assess_antimalware,
        assess_filevault,
    },
    test_support::{
        APPROVED_APP_BUNDLE_ID, APPROVED_APP_NAME, CLIENT_ID, CLIENT_SECRET, FakeJamfPro,
        MAC_ENCRYPTED, MAC_ENCRYPTING, MAC_EXCLUDED_GROUP, MAC_NO_ANTIMALWARE, MAC_STALE,
        MAC_UNENCRYPTED, MAC_UNMANAGED, MANAGEMENT_PASSWORD_SENTINEL, Page, RECOVERY_KEY_SENTINEL,
        antimalware_parameters, antimalware_settings_from, antimalware_test_settings,
        computer_json, falcon_app, filevault_parameters, filevault_settings_from,
        filevault_test_settings, inventory_page, safari_app, secret_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, health::HealthState, portable},
    test_settings::{Settings, State as SettingState, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

async fn collect_with(
    fake: &FakeJamfPro,
    fv: &FileVaultParameters,
    am: &AntimalwareParameters,
) -> super::Collected {
    let (_dir, file) = secret_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    observe(
        &config,
        &filevault_settings_from(fv),
        &antimalware_settings_from(am),
        super::deadline(),
    )
    .await
}

fn fv_standings(receipt: &Receipt) -> BTreeMap<String, FileVaultStanding> {
    receipt
        .filevault
        .computers
        .iter()
        .map(|c| (c.computer_id.clone(), c.standing))
        .collect()
}

fn am_standings(receipt: &Receipt) -> BTreeMap<String, AntimalwareStanding> {
    receipt
        .antimalware
        .computers
        .iter()
        .map(|c| (c.computer_id.clone(), c.standing))
        .collect()
}

#[tokio::test]
async fn all_managed_macs_encrypted_and_with_approved_app_pass() {
    let fake = FakeJamfPro::start().await;
    fake.all_passing();
    let collected = collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(receipt.filevault.coverage, CoverageState::Complete);
    assert_eq!(receipt.filevault.in_scope, 1);
    assert_eq!(receipt.filevault.encrypted, 1);
    assert_eq!(receipt.antimalware.outcome, Outcome::Passed);
    assert_eq!(receipt.antimalware.coverage, CoverageState::Complete);
    assert_eq!(receipt.antimalware.in_scope, 1);
    assert_eq!(receipt.antimalware.installed, 1);
    assert_eq!(
        fv_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), FileVaultStanding::Encrypted),
            (MAC_EXCLUDED_GROUP.to_owned(), FileVaultStanding::OutOfScope),
            (MAC_UNMANAGED.to_owned(), FileVaultStanding::OutOfScope),
        ])
    );
    assert_eq!(
        am_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), AntimalwareStanding::Installed),
            (
                MAC_EXCLUDED_GROUP.to_owned(),
                AntimalwareStanding::OutOfScope
            ),
            (MAC_UNMANAGED.to_owned(), AntimalwareStanding::OutOfScope),
        ])
    );
    assert_eq!(fake.token_hits(), 1);
    assert_eq!(fake.inventory_hits(), 1);
    assert!(fake.queries()[0].contains("sort=id%3Aasc"));
    assert!(fake.queries()[0].contains("section=DISK_ENCRYPTION"));
    assert!(fake.queries()[0].contains("section=APPLICATIONS"));
    assert!(fake.queries()[0].contains("section=GROUP_MEMBERSHIPS"));
}

#[tokio::test]
async fn mixed_fleet_produces_stated_per_computer_outcomes_and_receipt_fields() {
    let fake = FakeJamfPro::start().await;
    let collected = collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
    let receipt = &collected.receipt;
    assert_eq!(
        fv_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), FileVaultStanding::Encrypted),
            (MAC_UNENCRYPTED.to_owned(), FileVaultStanding::NotEncrypted),
            (MAC_ENCRYPTING.to_owned(), FileVaultStanding::UndecidedState),
            (MAC_STALE.to_owned(), FileVaultStanding::InventoryStale),
            (MAC_NO_ANTIMALWARE.to_owned(), FileVaultStanding::Encrypted),
            (MAC_EXCLUDED_GROUP.to_owned(), FileVaultStanding::OutOfScope),
            (MAC_UNMANAGED.to_owned(), FileVaultStanding::OutOfScope),
        ])
    );
    assert_eq!(receipt.filevault.outcome, Outcome::Failed);
    assert_eq!(
        (
            receipt.filevault.in_scope,
            receipt.filevault.encrypted,
            receipt.filevault.not_encrypted,
            receipt.filevault.undecided,
        ),
        (5, 2, 1, 2)
    );
    assert_eq!(
        am_standings(receipt),
        BTreeMap::from([
            (MAC_ENCRYPTED.to_owned(), AntimalwareStanding::Installed),
            (MAC_UNENCRYPTED.to_owned(), AntimalwareStanding::Installed),
            (MAC_ENCRYPTING.to_owned(), AntimalwareStanding::Installed),
            (MAC_STALE.to_owned(), AntimalwareStanding::InventoryStale),
            (MAC_NO_ANTIMALWARE.to_owned(), AntimalwareStanding::Missing),
            (
                MAC_EXCLUDED_GROUP.to_owned(),
                AntimalwareStanding::OutOfScope
            ),
            (MAC_UNMANAGED.to_owned(), AntimalwareStanding::OutOfScope),
        ])
    );
    assert_eq!(receipt.antimalware.outcome, Outcome::Failed);
    assert_eq!(
        (
            receipt.antimalware.in_scope,
            receipt.antimalware.installed,
            receipt.antimalware.missing,
            receipt.antimalware.undecided,
        ),
        (5, 3, 1, 1)
    );
    let mac = receipt
        .filevault
        .computers
        .iter()
        .find(|c| c.computer_id == MAC_ENCRYPTED)
        .unwrap();
    assert_eq!(mac.serial_number.as_deref(), Some("C02SN101"));
    assert_eq!(mac.name.as_deref(), Some("Ana's MacBook Pro"));
    assert_eq!(mac.user_email.as_deref(), Some("ana@northwind.example"));
    assert_eq!(mac.partition_name.as_deref(), Some("Macintosh HD"));
    assert_eq!(mac.filevault_state.as_deref(), Some("ENCRYPTED"));
    assert_eq!(mac.filevault_percent, Some(100));
    assert_eq!(
        mac.encryption_configuration_name.as_deref(),
        Some("Standard FileVault Profile")
    );
    assert!(mac.report_date.is_some());
    assert!(!mac.reason.is_empty());
}

#[tokio::test]
async fn every_undecided_and_failing_filevault_state_classifies_strictly() {
    for undecided_state in [
        Some("ENCRYPTING"),
        Some("ENCRYPTING_PAUSED"),
        Some("OPTIMIZING"),
        Some("RESTART_NEEDED"),
        Some("UNKNOWN"),
        Some("SOME_FUTURE_STATE"),
        None,
    ] {
        let fake = FakeJamfPro::start().await;
        fake.set_page(
            0,
            vec![Page::ok(inventory_page(
                2,
                vec![
                    computer_json(
                        "1",
                        "Mac 1",
                        "a@northwind.example",
                        true,
                        Some(1),
                        Some("ENCRYPTED"),
                        Some(100),
                        &[],
                        vec![falcon_app()],
                    ),
                    computer_json(
                        "2",
                        "Mac 2",
                        "b@northwind.example",
                        true,
                        Some(1),
                        undecided_state,
                        Some(50),
                        &[],
                        vec![falcon_app()],
                    ),
                ],
            ))],
        );
        let receipt = collect_with(&fake, &filevault_parameters(), &antimalware_parameters())
            .await
            .receipt;
        assert_eq!(
            receipt.filevault.outcome,
            Outcome::InsufficientEvidence,
            "state {undecided_state:?} must never pass"
        );
        assert_eq!(receipt.filevault.undecided, 1, "state {undecided_state:?}");
    }

    for failing_state in [
        "UNENCRYPTED",
        "DECRYPTED",
        "DECRYPTING",
        "DECRYPTING_PAUSED",
        "INELIGIBLE",
    ] {
        let fake = FakeJamfPro::start().await;
        fake.set_page(
            0,
            vec![Page::ok(inventory_page(
                1,
                vec![computer_json(
                    "1",
                    "Mac 1",
                    "a@northwind.example",
                    true,
                    Some(1),
                    Some(failing_state),
                    Some(0),
                    &[],
                    vec![falcon_app()],
                )],
            ))],
        );
        let receipt = collect_with(&fake, &filevault_parameters(), &antimalware_parameters())
            .await
            .receipt;
        assert_eq!(
            receipt.filevault.outcome,
            Outcome::Failed,
            "state {failing_state} must fail"
        );
        assert_eq!(receipt.filevault.not_encrypted, 1);
    }
}

#[tokio::test]
async fn stale_or_missing_inventory_report_is_insufficient_evidence_for_both_tests() {
    for (days, fv_state, apps) in [
        (Some(30), Some("ENCRYPTED"), vec![falcon_app()]),
        (Some(30), Some("UNENCRYPTED"), vec![safari_app()]),
        (None, Some("ENCRYPTED"), vec![falcon_app()]),
    ] {
        let fake = FakeJamfPro::start().await;
        fake.set_page(
            0,
            vec![Page::ok(inventory_page(
                1,
                vec![computer_json(
                    "1",
                    "Stale Mac",
                    "stale@northwind.example",
                    true,
                    days,
                    fv_state,
                    Some(100),
                    &[],
                    apps,
                )],
            ))],
        );
        let receipt = collect_with(&fake, &filevault_parameters(), &antimalware_parameters())
            .await
            .receipt;
        assert_eq!(receipt.filevault.outcome, Outcome::InsufficientEvidence);
        assert_eq!(receipt.antimalware.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            fv_standings(&receipt)["1"],
            FileVaultStanding::InventoryStale
        );
        assert_eq!(
            am_standings(&receipt)["1"],
            AntimalwareStanding::InventoryStale
        );
    }
}

#[tokio::test]
async fn antimalware_matches_case_insensitively_by_name_or_bundle_id_and_fails_when_missing() {
    let fake = FakeJamfPro::start().await;
    fake.set_page(
        0,
        vec![Page::ok(inventory_page(
            1,
            vec![computer_json(
                "1",
                "Ana's Mac",
                "ana@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &[],
                vec![falcon_app(), safari_app()],
            )],
        ))],
    );
    // Match by bundle ID with mixed case.
    let by_bundle = AntimalwareParameters {
        excluded_computer_group_ids: Vec::new(),
        max_days_since_inventory_report: Some(7),
        approved_applications: Some(vec![APPROVED_APP_BUNDLE_ID.to_ascii_lowercase()]),
    };
    let receipt = collect_with(&fake, &filevault_parameters(), &by_bundle)
        .await
        .receipt;
    assert_eq!(receipt.antimalware.outcome, Outcome::Passed);
    let matched = receipt.antimalware.computers[0]
        .matched_application
        .as_ref()
        .unwrap();
    assert_eq!(matched.name.as_deref(), Some(APPROVED_APP_NAME));
    assert_eq!(matched.bundle_id.as_deref(), Some(APPROVED_APP_BUNDLE_ID));
    assert_eq!(matched.version.as_deref(), Some("7.18.0"));

    // Different approved app -> Failed.
    let different = AntimalwareParameters {
        approved_applications: Some(vec!["sentinelone.app".to_owned()]),
        ..by_bundle
    };
    let receipt = collect_with(&fake, &filevault_parameters(), &different)
        .await
        .receipt;
    assert_eq!(receipt.antimalware.outcome, Outcome::Failed);
    assert_eq!(am_standings(&receipt)["1"], AntimalwareStanding::Missing);
}

#[tokio::test]
async fn denied_privilege_names_read_computers_and_differs_from_expired_token() {
    let fake = FakeJamfPro::start().await;
    fake.set_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let collected = collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::PrivilegeDenied)
    );
    assert_eq!(
        collected.receipt.inputs.missing_privileges,
        [READ_COMPUTERS_PRIVILEGE]
    );
    assert_eq!(
        rules::privilege_granted(&collected.receipt.inputs),
        Some(false)
    );
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.antimalware.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    assert_eq!(
        collected.receipt.antimalware.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    let check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(READ_COMPUTERS_PRIVILEGE))
    );
}

#[tokio::test]
async fn mid_run_expired_token_refreshes_once_and_persistent_401_is_authentication_error() {
    let fake = FakeJamfPro::start().await;
    fake.set_page(
        0,
        vec![Page::ok(inventory_page(
            3,
            vec![
                computer_json(
                    "1",
                    "Mac 1",
                    "a@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                ),
                computer_json(
                    "2",
                    "Mac 2",
                    "b@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                ),
            ],
        ))],
    );
    fake.set_page(
        1,
        vec![Page::ok(inventory_page(
            3,
            vec![computer_json(
                "3",
                "Mac 3",
                "c@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &[],
                vec![falcon_app()],
            )],
        ))],
    );
    // Expire token on the 2nd inventory hit (page 1); client must refresh once and succeed.
    fake.expire_token_on_inventory_hit(2);
    let (_dir, file) = secret_file();
    let jamf = JamfPro::new(fake.origin.clone())
        .unwrap()
        .with_page_size(2)
        .with_backoff_unit(Duration::from_millis(1));
    let config = Config::fixture_with_client(WORKSPACE, "jamf.fixture", CLIENT_ID, file, jamf);
    let collected = observe(
        &config,
        &filevault_test_settings(),
        &antimalware_test_settings(),
        super::deadline(),
    )
    .await;
    assert_eq!(fake.token_hits(), 2);
    assert_eq!(collected.receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.antimalware.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.inputs.computers.len(), 3);

    // Persistent 401 after refresh -> Authentication error, NEVER PrivilegeDenied.
    let fake_401 = FakeJamfPro::start().await;
    fake_401.reject_all_inventory_tokens();
    let collected = collect_with(
        &fake_401,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::CredentialsRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::Authentication)
    );
    assert!(collected.receipt.inputs.missing_privileges.is_empty());
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        collected.receipt.antimalware.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_401.token_hits(), 2);

    // Token endpoint refuses credentials (e.g. secret not rotated after role change).
    let fake_refused = FakeJamfPro::start().await;
    fake_refused.set_token_status(StatusCode::UNAUTHORIZED);
    let collected = collect_with(
        &fake_refused,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::CredentialsRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        collected.receipt.antimalware.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_refused.inventory_hits(), 0);

    // Missing secret file reads nothing and makes zero HTTP requests.
    let fake_unused = FakeJamfPro::start().await;
    let dir = tempfile::tempdir().unwrap();
    let missing_config = Config::fixture(
        WORKSPACE,
        fake_unused.origin.clone(),
        dir.path().join("missing"),
    );
    let collected = observe(
        &missing_config,
        &filevault_test_settings(),
        &antimalware_test_settings(),
        super::deadline(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        collected.receipt.antimalware.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake_unused.token_hits(), 0);
}

#[tokio::test]
async fn failed_page_and_total_count_mismatch_are_pagination_gap_insufficient_evidence() {
    // Case A: Page 1 fails with 500 after page 0 succeeded.
    let fake = FakeJamfPro::start().await;
    fake.set_page(
        0,
        vec![Page::ok(inventory_page(
            3,
            vec![
                computer_json(
                    "1",
                    "Mac 1",
                    "a@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                ),
                computer_json(
                    "2",
                    "Mac 2",
                    "b@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                ),
            ],
        ))],
    );
    fake.set_page(1, vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)]);
    let (_dir, file) = secret_file();
    let jamf = JamfPro::new(fake.origin.clone())
        .unwrap()
        .with_page_size(2)
        .with_backoff_unit(Duration::from_millis(1));
    let config = Config::fixture_with_client(WORKSPACE, "jamf.fixture", CLIENT_ID, file, jamf);
    let collected = observe(
        &config,
        &filevault_test_settings(),
        &antimalware_test_settings(),
        super::deadline(),
    )
    .await;
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.receipt.filevault.coverage, CoverageState::Partial);
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::PaginationGap]
    );
    assert_eq!(collected.health.state, HealthState::Degraded);

    // Case B: totalCount reports 3 computers, but page 0 returns only 1 (truncated response).
    let truncated = FakeJamfPro::start().await;
    truncated.set_page(
        0,
        vec![Page::ok(inventory_page(
            3,
            vec![computer_json(
                "1",
                "Mac 1",
                "a@northwind.example",
                true,
                Some(1),
                Some("ENCRYPTED"),
                Some(100),
                &[],
                vec![falcon_app()],
            )],
        ))],
    );
    let collected = collect_with(
        &truncated,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.antimalware.outcome,
        Outcome::InsufficientEvidence
    );

    // Case C: HTTP 429 retries with Retry-After and succeeds; persistent 429 is RateLimited.
    let rate_limit = FakeJamfPro::start().await;
    rate_limit.set_page(
        0,
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(inventory_page(
                1,
                vec![computer_json(
                    "1",
                    "Mac 1",
                    "a@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                )],
            )),
        ],
    );
    let collected = collect_with(
        &rate_limit,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(rate_limit.inventory_hits(), 2);

    let always_429 = FakeJamfPro::start().await;
    always_429.set_page(0, vec![Page::status(StatusCode::TOO_MANY_REQUESTS)]);
    let collected = collect_with(
        &always_429,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        collected.receipt.filevault.coverage_reasons,
        [CoverageReason::RateLimit]
    );
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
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
async fn no_client_secret_bearer_token_or_recovery_key_reaches_logs_debug_or_receipts() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeJamfPro::start().await;
    let (_dir, file) = secret_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    let collected = observe(
        &config,
        &filevault_test_settings(),
        &antimalware_test_settings(),
        super::deadline(),
    )
    .await;
    tracing::info!(?config, "logged jamf pro connector");

    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let am_check = rules::antimalware_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    let fv_export =
        serde_json::to_string(&portable::export(WORKSPACE, &fv_check).unwrap()).unwrap();
    let am_export =
        serde_json::to_string(&portable::export(WORKSPACE, &am_check).unwrap()).unwrap();
    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    let printed = format!("{config:?} {secret:?}");

    let tokens = fake.issued_tokens();
    assert!(!tokens.is_empty());
    let mut forbidden = vec![
        CLIENT_SECRET.to_owned(),
        RECOVERY_KEY_SENTINEL.to_owned(),
        MANAGEMENT_PASSWORD_SENTINEL.to_owned(),
    ];
    forbidden.extend(tokens);

    for text in [&receipt_json, &fv_export, &am_export, &logs, &printed] {
        for sentinel in &forbidden {
            assert!(!text.contains(sentinel), "leaked {sentinel}");
        }
    }
}

fn exported_for(
    rule: crate::connector_contract::RuleIdentity,
    document: Value,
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

#[tokio::test]
async fn stored_receipt_and_portable_exports_replay_offline_and_reject_tampering() {
    let failing = FakeJamfPro::start().await;
    let passing = FakeJamfPro::start().await;
    passing.all_passing();

    let mut seen_outcomes = BTreeSet::new();
    for (fake, fv_params, am_params) in [
        (&passing, filevault_parameters(), antimalware_parameters()),
        (&failing, filevault_parameters(), antimalware_parameters()),
        (
            &passing,
            FileVaultParameters::default(),
            AntimalwareParameters::default(),
        ),
    ] {
        let collected = collect_with(fake, &fv_params, &am_params).await;
        let receipt = &collected.receipt;
        seen_outcomes.insert(receipt.filevault.outcome.as_str());

        let mut stored: Receipt =
            serde_json::from_value(serde_json::to_value(receipt).unwrap()).unwrap();
        stored.filevault.outcome = match receipt.filevault.outcome {
            Outcome::Passed => Outcome::Failed,
            Outcome::Failed | Outcome::InsufficientEvidence => Outcome::Passed,
        };
        stored.antimalware.outcome = match receipt.antimalware.outcome {
            Outcome::Passed => Outcome::Failed,
            Outcome::Failed | Outcome::InsufficientEvidence => Outcome::Passed,
        };
        assert_eq!(
            stored.replay(),
            Some((receipt.filevault.outcome, receipt.antimalware.outcome))
        );

        let fv_check = rules::filevault_result(
            WORKSPACE,
            &receipt.inputs,
            &receipt.filevault,
            &collected.filevault_settings,
            collected.started_at,
        );
        let fv_verified = portable::export(WORKSPACE, &fv_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        assert_eq!(fv_verified.outcome, fv_check.outcome());

        let am_check = rules::antimalware_result(
            WORKSPACE,
            &receipt.inputs,
            &receipt.antimalware,
            &collected.antimalware_settings,
            collected.started_at,
        );
        let am_verified = portable::export(WORKSPACE, &am_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        assert_eq!(am_verified.outcome, am_check.outcome());
    }
    assert_eq!(
        seen_outcomes,
        BTreeSet::from(["passed", "failed", "insufficient_evidence"])
    );

    // Unknown rule version fails offline receipt replay.
    let mut bad_version =
        collect_with(&passing, &filevault_parameters(), &antimalware_parameters())
            .await
            .receipt;
    bad_version.filevault_rule_version = "jamf-pro.filevault-enabled@99".to_owned();
    assert_eq!(bad_version.replay(), None);

    // Tampering with recorded settings or judged payloads is refused by replay_judged.
    let collected =
        collect_with(&passing, &filevault_parameters(), &antimalware_parameters()).await;
    let am_check = rules::antimalware_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    let base_record = portable::export(WORKSPACE, &am_check).unwrap().record;

    // Swapping approved app so the passing Mac no longer matches fails replay.
    let other_apps = antimalware_settings_from(&AntimalwareParameters {
        approved_applications: Some(vec!["sentinelone.app".to_owned()]),
        ..antimalware_parameters()
    });
    let mut swapped = base_record.clone();
    swapped["settings"] = serde_json::to_value(other_apps.all()).unwrap();
    assert!(
        exported_for(ANTIMALWARE_RULE, swapped)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );

    // Unnormalized uppercase in approved_antimalware_applications fails replay.
    let mut unnormalized = base_record.clone();
    unnormalized["settings"][2]["value"]["names"] = json!(["CrowdStrike Falcon.app"]);
    assert!(
        exported_for(ANTIMALWARE_RULE, unnormalized)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );

    // Bogus default on a parameter with no published default fails replay.
    let mut bogus_default = base_record.clone();
    bogus_default["settings"][1] = json!({
        "key": MAX_DAYS_SINCE_INVENTORY_REPORT.key,
        "label": MAX_DAYS_SINCE_INVENTORY_REPORT.label,
        "state": "default",
        "value": {"kind": "days", "days": 7},
        "source": "invented",
        "version": "1",
    });
    assert!(
        exported_for(ANTIMALWARE_RULE, bogus_default)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );

    // Overflowing bucket count in FileVault judged payload fails consistent() check.
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let mut overflow_fv = portable::export(WORKSPACE, &fv_check).unwrap().record;
    overflow_fv["judged"] = json!({
        "buckets": [
            {
                "groupIds": ["1"],
                "encrypted": u32::MAX,
                "oldestEncryptedReportAt": Utc::now().to_rfc3339(),
                "notEncrypted": 0,
                "newestNotEncryptedReportAt": null,
                "undecided": 1
            }
        ]
    });
    assert!(
        exported_for(FILEVAULT_RULE, overflow_fv)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );
}

#[test]
fn large_fleet_check_export_trims_observations_to_fit_while_preserving_counts_and_replay() {
    let now = Utc::now();
    let computers: Vec<Computer> = (0..400)
        .map(|i| Computer {
            id: format!("mac-{i:04}"),
            serial_number: Some(format!("C02SERIAL{i:04}")),
            name: Some(format!("Northwind Managed MacBook Pro {i:04}")),
            user_email: Some(format!("engineer-{i:04}@northwind.example")),
            managed: Some(true),
            report_date: Some(now - ChronoDuration::days(1)),
            partition_name: Some("Macintosh HD".to_owned()),
            filevault_state: Some("ENCRYPTED".to_owned()),
            filevault_percent: Some(100),
            encryption_configuration_name: Some("Corporate FileVault Profile".to_owned()),
            group_ids: vec!["1".to_owned()],
            applications: Some(vec![Application {
                name: Some(APPROVED_APP_NAME.to_owned()),
                bundle_id: Some(APPROVED_APP_BUNDLE_ID.to_owned()),
                version: Some("7.18.0".to_owned()),
            }]),
        })
        .collect();
    let inputs = Inputs {
        server_host: "northwind.jamfcloud.com".to_owned(),
        observed_at: now,
        filevault_parameters: filevault_parameters(),
        antimalware_parameters: antimalware_parameters(),
        missing_privileges: Vec::new(),
        expected_total_computers: Some(400),
        computers,
        computers_error: None,
    };
    let fv = assess_filevault(&inputs);
    let fv_check =
        rules::filevault_result(WORKSPACE, &inputs, &fv, &filevault_test_settings(), now);
    assert!(portable::fits(WORKSPACE, &fv_check));
    assert!(
        fv_check
            .observations()
            .iter()
            .any(|obs| obs.key == "computers-not-listed")
    );
    let verified = portable::export(WORKSPACE, &fv_check)
        .unwrap()
        .replay_judged(rules::RULES, &rules::JUDGES)
        .unwrap();
    assert_eq!(verified.outcome, Outcome::Passed.contract());

    let am = assess_antimalware(&inputs);
    let am_check =
        rules::antimalware_result(WORKSPACE, &inputs, &am, &antimalware_test_settings(), now);
    assert!(portable::fits(WORKSPACE, &am_check));
    assert!(
        am_check
            .observations()
            .iter()
            .any(|obs| obs.key == "computers-not-listed")
    );
    let am_verified = portable::export(WORKSPACE, &am_check)
        .unwrap()
        .replay_judged(rules::RULES, &rules::JUDGES)
        .unwrap();
    assert_eq!(am_verified.outcome, Outcome::Passed.contract());
}

fn env_lookup(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let owned: Vec<(String, String)> = values
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| {
        owned
            .iter()
            .find_map(|(name, value)| (name == key).then(|| value.clone()))
    }
}

#[test]
fn deployment_settings_validate_https_host_and_reject_ssrf_targets() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let base = [
        ("OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_URL",
            "https://northwind.jamfcloud.com",
        ),
        ("OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID", CLIENT_ID),
        (
            "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
            "/run/secrets/jamf_secret",
        ),
    ];
    assert!(
        Config::from_settings(&policy, true, env_lookup(&[]))
            .unwrap()
            .is_none()
    );
    let config = Config::from_settings(&policy, true, env_lookup(&base))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.server_host(), "northwind.jamfcloud.com");
    assert!(!format!("{config:?}").contains("/run/secrets"));

    // Custom port on a valid HTTPS domain (common for on-premises Jamf Pro) is accepted.
    let mut on_prem = base;
    on_prem[1].1 = "https://jamf.northwind.example:8443/";
    let on_prem_cfg = Config::from_settings(&policy, true, env_lookup(&on_prem))
        .unwrap()
        .unwrap();
    assert_eq!(on_prem_cfg.server_host(), "jamf.northwind.example");

    // Refuses without shared OIDC or in public demo mode.
    assert!(Config::from_settings(&policy, false, env_lookup(&base)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_lookup(&base)).is_err());

    // Refuses non-HTTPS, path, query, fragment, userinfo, localhost, and IP literals (SSRF).
    for bad_url in [
        "http://northwind.jamfcloud.com",
        "https://northwind.jamfcloud.com/api",
        "https://northwind.jamfcloud.com?foo=bar",
        "https://northwind.jamfcloud.com#frag",
        "https://user:pass@northwind.jamfcloud.com",
        "https://localhost",
        "https://jamf.localhost",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://10.0.0.5",
        "https://[::1]",
        "https://intranet",
    ] {
        let mut with_bad = base;
        with_bad[1].1 = bad_url;
        assert!(
            Config::from_settings(&policy, true, env_lookup(&with_bad)).is_err(),
            "must refuse {bad_url}"
        );
    }
}

#[test]
fn test_setting_parameters_have_no_defaults_and_normalize_inputs() {
    assert!(EXCLUDED_COMPUTER_GROUP_IDS.default.is_none());
    assert!(MAX_DAYS_SINCE_INVENTORY_REPORT.default.is_none());
    assert!(APPROVED_ANTIMALWARE_APPLICATIONS.default.is_none());

    let unset_fv = Settings::defaults(FILEVAULT_PARAMETERS.parameters);
    assert!(unset_fv.conforms(FILEVAULT_PARAMETERS.parameters));
    let parsed_fv = FileVaultParameters::from_settings(&unset_fv);
    assert!(!parsed_fv.decided());
    assert_eq!(parsed_fv.missing(), [INVENTORY_WINDOW_PARAMETER]);

    let unset_am = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters);
    assert!(unset_am.conforms(ANTIMALWARE_PARAMETERS.parameters));
    let parsed_am = AntimalwareParameters::from_settings(&unset_am);
    assert!(!parsed_am.decided());
    assert_eq!(
        parsed_am.missing(),
        [INVENTORY_WINDOW_PARAMETER, APPROVED_APPS_PARAMETER]
    );

    assert_eq!(
        APPROVED_ANTIMALWARE_APPLICATIONS.normalized(SettingValue::Names {
            names: vec![
                " CrowdStrike Falcon.app ".into(),
                "crowdstrike falcon.app".into(),
                "com.SentinelOne.Agent".into(),
            ],
        }),
        SettingValue::Names {
            names: vec![
                "com.sentinelone.agent".into(),
                "crowdstrike falcon.app".into(),
            ],
        }
    );
    assert_eq!(
        EXCLUDED_COMPUTER_GROUP_IDS.normalized(SettingValue::Names {
            names: vec![" 99 ".into(), "12".into(), "99".into()],
        }),
        SettingValue::Names {
            names: vec!["12".into(), "99".into()],
        }
    );
    assert!(!EXCLUDED_COMPUTER_GROUP_IDS.accepts(&SettingValue::Names {
        names: vec!["bad group".into()],
    }));

    // Explicit State::None for approved applications stays undecided.
    let empty_apps = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters)
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        )
        .with(
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
            SettingValue::Names { names: Vec::new() },
        );
    assert!(empty_apps.conforms(ANTIMALWARE_PARAMETERS.parameters));
    assert_eq!(
        empty_apps
            .get(APPROVED_ANTIMALWARE_APPLICATIONS.key)
            .unwrap()
            .state,
        SettingState::None
    );
    let parsed_empty = AntimalwareParameters::from_settings(&empty_apps);
    assert!(!parsed_empty.decided());
    assert_eq!(parsed_empty.missing(), [APPROVED_APPS_PARAMETER]);
}
