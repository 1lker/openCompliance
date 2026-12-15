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
    client::{ClientSecret, JamfPro, MIN_JAMF_PRO_VERSION},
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
        APPROVED_APP_BUNDLE_ID, APPROVED_APP_NAME, CLIENT_ID, CLIENT_SECRET, EXCLUDED_GROUP_ID,
        FakeJamfPro, MAC_ENCRYPTED, MAC_ENCRYPTING, MAC_EXCLUDED_GROUP, MAC_NO_ANTIMALWARE,
        MAC_STALE, MAC_UNENCRYPTED, MAC_UNMANAGED, MANAGEMENT_PASSWORD_SENTINEL, Page,
        RECOVERY_KEY_SENTINEL, antimalware_parameters, antimalware_settings_from,
        antimalware_test_settings, computer_json, falcon_app, filevault_parameters,
        filevault_settings_from, filevault_test_settings, inventory_page, safari_app, secret_file,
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
    assert!(
        !collected
            .receipt
            .filevault
            .reason
            .to_ascii_lowercase()
            .contains("rotat")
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

    // Token endpoint refuses invalid, disabled, or revoked client credentials (HTTP 401).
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
    assert!(
        !collected
            .receipt
            .filevault
            .reason
            .to_ascii_lowercase()
            .contains("api role")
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

    // Overflowing count in FileVault judged payload fails consistent() check.
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    let fv_base = portable::export(WORKSPACE, &fv_check).unwrap().record;
    let mut overflow_fv = fv_base.clone();
    overflow_fv["judged"] = json!({
        "excludedComputerGroupIds": [EXCLUDED_GROUP_ID],
        "encrypted": u32::MAX,
        "oldestEncryptedReportAt": Utc::now().to_rfc3339(),
        "notEncrypted": 0,
        "newestNotEncryptedReportAt": null,
        "undecided": 1
    });
    assert!(
        exported_for(FILEVAULT_RULE, overflow_fv)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );

    // Tampering with excluded_computer_group_ids in settings without updating judged fails replay.
    let other_excluded_fv = filevault_settings_from(&FileVaultParameters {
        excluded_computer_group_ids: vec!["77".to_owned()],
        ..filevault_parameters()
    });
    let mut tampered_fv_groups = fv_base;
    tampered_fv_groups["settings"] = serde_json::to_value(other_excluded_fv.all()).unwrap();
    assert!(
        exported_for(FILEVAULT_RULE, tampered_fv_groups)
            .replay_judged(rules::RULES, &rules::JUDGES)
            .is_err()
    );

    let other_excluded_am = antimalware_settings_from(&AntimalwareParameters {
        excluded_computer_group_ids: vec!["77".to_owned()],
        ..antimalware_parameters()
    });
    let mut tampered_am_groups = base_record;
    tampered_am_groups["settings"] = serde_json::to_value(other_excluded_am.all()).unwrap();
    assert!(
        exported_for(ANTIMALWARE_RULE, tampered_am_groups)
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

#[test]
fn large_fleet_with_diverse_smart_groups_fits_portable_export_and_replays_offline() {
    let now = Utc::now();
    let in_scope_count = 450usize;
    let mut computers: Vec<Computer> = (0..in_scope_count)
        .map(|i| Computer {
            id: format!("mac-{i:04}"),
            serial_number: Some(format!("C02SMART{i:04}")),
            name: Some(format!("Northwind Smart-Group MacBook Pro {i:04}")),
            user_email: Some(format!("staff-{i:04}@northwind.example")),
            managed: Some(true),
            report_date: Some(now - ChronoDuration::days(1)),
            partition_name: Some("Macintosh HD".to_owned()),
            filevault_state: Some("ENCRYPTED".to_owned()),
            filevault_percent: Some(100),
            encryption_configuration_name: Some("Corporate FileVault Profile".to_owned()),
            // Every Mac belongs to a unique combination of 12 static and smart groups.
            group_ids: vec![
                "1".to_owned(),
                format!("smart-unique-{i:04}"),
                format!("site-{}", i % 17),
                format!("dept-{}", i % 23),
                format!("model-{}", i % 13),
                format!("os-{}", i % 19),
                format!("patch-{}", i % 29),
                format!("team-{}", i % 31),
                format!("region-{}", i % 7),
                format!("role-{}", i % 11),
                format!("building-{}", i % 37),
                format!("floor-{}", i % 5),
            ],
            applications: Some(vec![Application {
                name: Some(APPROVED_APP_NAME.to_owned()),
                bundle_id: Some(APPROVED_APP_BUNDLE_ID.to_owned()),
                version: Some("7.18.0".to_owned()),
            }]),
        })
        .collect();
    // Add excluded-group Macs with failing state and distinct smart groups; they must stay out of scope.
    for i in 0..10usize {
        computers.push(Computer {
            id: format!("lab-{i:02}"),
            serial_number: Some(format!("C02LAB{i:02}")),
            name: Some(format!("Lab Mac {i:02}")),
            user_email: Some(format!("lab-{i:02}@northwind.example")),
            managed: Some(true),
            report_date: Some(now - ChronoDuration::days(1)),
            partition_name: Some("Macintosh HD".to_owned()),
            filevault_state: Some("UNENCRYPTED".to_owned()),
            filevault_percent: Some(0),
            encryption_configuration_name: None,
            group_ids: vec![EXCLUDED_GROUP_ID.to_owned(), format!("lab-smart-{i:02}")],
            applications: Some(vec![]),
        });
    }

    let inputs = Inputs {
        server_host: "northwind.jamfcloud.com".to_owned(),
        observed_at: now,
        filevault_parameters: filevault_parameters(),
        antimalware_parameters: antimalware_parameters(),
        missing_privileges: Vec::new(),
        expected_total_computers: Some(computers.len() as u64),
        computers,
        computers_error: None,
    };

    let receipt = Receipt::new(inputs.clone());
    assert_eq!(receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(receipt.filevault.in_scope, in_scope_count as u32);
    assert_eq!(receipt.antimalware.outcome, Outcome::Passed);
    assert_eq!(receipt.antimalware.in_scope, in_scope_count as u32);
    assert_eq!(receipt.replay(), Some((Outcome::Passed, Outcome::Passed)));

    let fv_check = rules::filevault_result(
        WORKSPACE,
        &inputs,
        &receipt.filevault,
        &filevault_test_settings(),
        now,
    );
    assert!(
        portable::fits(WORKSPACE, &fv_check),
        "FileVault export must fit portable::MAX_BYTES with diverse smart groups"
    );
    let fv_bundle = portable::export(WORKSPACE, &fv_check).unwrap();
    assert!(
        serde_json::to_vec(&fv_bundle).unwrap().len()
            <= open_compliance_google_workspace::portable::MAX_BYTES
    );
    let fv_kept = fv_check
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("computer-"))
        .count();
    assert!(fv_kept > 0 && fv_kept < in_scope_count);
    let fv_omitted = fv_check
        .observations()
        .iter()
        .find(|obs| obs.key == "computers-not-listed")
        .expect("FileVault export should include one computers-not-listed row");
    assert!(
        fv_omitted
            .detail
            .contains(&(in_scope_count - fv_kept).to_string())
    );
    assert_eq!(
        fv_bundle
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed.contract()
    );

    let am_check = rules::antimalware_result(
        WORKSPACE,
        &inputs,
        &receipt.antimalware,
        &antimalware_test_settings(),
        now,
    );
    assert!(
        portable::fits(WORKSPACE, &am_check),
        "Anti-malware export must fit portable::MAX_BYTES with diverse smart groups"
    );
    let am_bundle = portable::export(WORKSPACE, &am_check).unwrap();
    assert!(
        serde_json::to_vec(&am_bundle).unwrap().len()
            <= open_compliance_google_workspace::portable::MAX_BYTES
    );
    let am_kept = am_check
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("computer-"))
        .count();
    assert!(am_kept > 0 && am_kept < in_scope_count);
    let am_omitted = am_check
        .observations()
        .iter()
        .find(|obs| obs.key == "computers-not-listed")
        .expect("Anti-malware export should include one computers-not-listed row");
    assert!(
        am_omitted
            .detail
            .contains(&(in_scope_count - am_kept).to_string())
    );
    assert_eq!(
        am_bundle
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed.contract()
    );
}

#[tokio::test]
async fn server_below_minimum_version_reports_version_requirement_reason_not_revoked() {
    // Case 1: Jamf Pro < 11.12.0 lacks POST /api/v1/oauth/token (HTTP 404).
    let older_token = FakeJamfPro::start().await;
    older_token.set_token_status(StatusCode::NOT_FOUND);
    let collected = collect_with(
        &older_token,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::Unavailable));
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::UnsupportedVersion)
    );
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.antimalware.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(
        collected
            .receipt
            .filevault
            .reason
            .contains(MIN_JAMF_PRO_VERSION)
    );
    assert!(
        collected
            .receipt
            .antimalware
            .reason
            .contains(MIN_JAMF_PRO_VERSION)
    );
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    assert!(
        fv_check
            .observations()
            .iter()
            .any(|obs| obs.key == "collection-error" && obs.detail.contains(MIN_JAMF_PRO_VERSION))
    );
    assert_eq!(older_token.inventory_hits(), 0);

    // Case 2: Jamf Pro 11.12.0..11.29.x has /api/v1/oauth/token but lacks
    // GET /api/v4/computers-inventory (HTTP 404).
    let older_inventory = FakeJamfPro::start().await;
    older_inventory.set_page(0, vec![Page::status(StatusCode::NOT_FOUND)]);
    let collected = collect_with(
        &older_inventory,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::UnsupportedVersion)
    );
    assert_eq!(rules::privilege_granted(&collected.receipt.inputs), None);
    assert_eq!(
        collected.receipt.filevault.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.antimalware.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(
        collected
            .receipt
            .filevault
            .reason
            .contains(MIN_JAMF_PRO_VERSION)
    );
    assert!(
        collected
            .receipt
            .antimalware
            .reason
            .contains(MIN_JAMF_PRO_VERSION)
    );
    let am_check = rules::antimalware_result(
        WORKSPACE,
        &collected.receipt.inputs,
        &collected.receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    assert!(
        am_check
            .observations()
            .iter()
            .any(|obs| obs.key == "collection-error" && obs.detail.contains(MIN_JAMF_PRO_VERSION))
    );
}

#[tokio::test]
async fn token_endpoint_classifies_only_rfc6749_refusal_statuses_as_revoked() {
    // Only HTTP 400 and 401 are credential-refusal statuses per RFC 6749 §5.2 and Jamf's
    // postoauthtoken reference (which documents 200 and 400 referencing RFC 6749 §5.2).
    for status in [StatusCode::BAD_REQUEST, StatusCode::UNAUTHORIZED] {
        let fake = FakeJamfPro::start().await;
        fake.set_token_status(status);
        let collected =
            collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
        assert_eq!(
            collected.failure,
            Some(Failure::CredentialsRefused),
            "status {status}"
        );
        assert_eq!(
            collected.health.state,
            HealthState::Revoked,
            "status {status}"
        );
        assert_eq!(collected.health.reason, None, "status {status}");
        assert_eq!(
            collected.receipt.inputs.computers_error,
            Some(SourceError::Authentication),
            "status {status}"
        );
        assert_eq!(fake.inventory_hits(), 0);
    }

    // HTTP 404 reports unsupported server version, never revoked credentials.
    let not_found = FakeJamfPro::start().await;
    not_found.set_token_status(StatusCode::NOT_FOUND);
    let collected = collect_with(
        &not_found,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::Unavailable));
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected.receipt.inputs.computers_error,
        Some(SourceError::UnsupportedVersion)
    );
    assert!(
        collected
            .receipt
            .filevault
            .reason
            .contains(MIN_JAMF_PRO_VERSION)
    );
    assert_eq!(not_found.inventory_hits(), 0);

    // Other 4xx (including 403, 405, 408, 415, 429) and 5xx statuses report Unavailable / Degraded,
    // never Revoked.
    for status in [
        StatusCode::FORBIDDEN,
        StatusCode::METHOD_NOT_ALLOWED,
        StatusCode::REQUEST_TIMEOUT,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let fake = FakeJamfPro::start().await;
        fake.set_token_status(status);
        let collected =
            collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
        assert_eq!(
            collected.failure,
            Some(Failure::Unavailable),
            "status {status}"
        );
        assert_eq!(
            collected.health.state,
            HealthState::Degraded,
            "status {status}"
        );
        assert_eq!(
            collected.health.reason,
            Some(CoverageReason::SourceUnavailable),
            "status {status}"
        );
        assert_eq!(
            collected.receipt.inputs.computers_error,
            Some(SourceError::Unavailable),
            "status {status}"
        );
        assert_eq!(fake.inventory_hits(), 0);
    }
}

#[tokio::test]
async fn missing_applications_and_unknown_management_are_insufficient_evidence() {
    // Subcase A: applications: null -> FileVault passes, anti-malware is ApplicationsUnknown.
    let fake_null_apps = FakeJamfPro::start().await;
    let mut mac_null_apps = computer_json(
        "201",
        "Mac Null Apps",
        "apps@northwind.example",
        true,
        Some(1),
        Some("ENCRYPTED"),
        Some(100),
        &["1"],
        vec![],
    );
    mac_null_apps["applications"] = Value::Null;
    fake_null_apps.set_page(0, vec![Page::ok(inventory_page(1, vec![mac_null_apps]))]);
    let collected = collect_with(
        &fake_null_apps,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.filevault.outcome, Outcome::Passed);
    assert_eq!(fv_standings(receipt)["201"], FileVaultStanding::Encrypted);
    assert_eq!(receipt.antimalware.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.antimalware.undecided, 1);
    assert_eq!(
        am_standings(receipt)["201"],
        AntimalwareStanding::ApplicationsUnknown
    );
    assert_eq!(
        receipt.replay(),
        Some((Outcome::Passed, Outcome::InsufficientEvidence))
    );
    let am_check = rules::antimalware_result(
        WORKSPACE,
        &receipt.inputs,
        &receipt.antimalware,
        &collected.antimalware_settings,
        collected.started_at,
    );
    assert_eq!(
        portable::export(WORKSPACE, &am_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence.contract()
    );

    // Subcase B: remoteManagement.managed: null -> ManagementUnknown for both checks, while an
    // excluded computer with managed: null stays OutOfScope.
    let fake_null_managed = FakeJamfPro::start().await;
    let mut mac_null_managed = computer_json(
        "202",
        "Mac Unknown Management",
        "mgmt@northwind.example",
        true,
        Some(1),
        Some("ENCRYPTED"),
        Some(100),
        &["1"],
        vec![falcon_app()],
    );
    mac_null_managed["general"]["remoteManagement"]["managed"] = Value::Null;
    let mut mac_excluded_null_managed = computer_json(
        "203",
        "Lab Unknown Management",
        "lab@northwind.example",
        true,
        Some(1),
        Some("UNENCRYPTED"),
        Some(0),
        &[EXCLUDED_GROUP_ID],
        vec![],
    );
    mac_excluded_null_managed["general"]["remoteManagement"]["managed"] = Value::Null;
    fake_null_managed.set_page(
        0,
        vec![Page::ok(inventory_page(
            2,
            vec![mac_null_managed, mac_excluded_null_managed],
        ))],
    );
    let collected = collect_with(
        &fake_null_managed,
        &filevault_parameters(),
        &antimalware_parameters(),
    )
    .await;
    let receipt = &collected.receipt;
    assert_eq!(receipt.filevault.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.filevault.in_scope, 1);
    assert_eq!(receipt.filevault.undecided, 1);
    assert_eq!(
        fv_standings(receipt)["202"],
        FileVaultStanding::ManagementUnknown
    );
    assert_eq!(fv_standings(receipt)["203"], FileVaultStanding::OutOfScope);
    assert_eq!(receipt.antimalware.outcome, Outcome::InsufficientEvidence);
    assert_eq!(receipt.antimalware.in_scope, 1);
    assert_eq!(receipt.antimalware.undecided, 1);
    assert_eq!(
        am_standings(receipt)["202"],
        AntimalwareStanding::ManagementUnknown
    );
    assert_eq!(
        am_standings(receipt)["203"],
        AntimalwareStanding::OutOfScope
    );
    assert_eq!(
        receipt.replay(),
        Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence))
    );
    let fv_check = rules::filevault_result(
        WORKSPACE,
        &receipt.inputs,
        &receipt.filevault,
        &collected.filevault_settings,
        collected.started_at,
    );
    assert_eq!(
        portable::export(WORKSPACE, &fv_check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence.contract()
    );
}

#[tokio::test]
async fn unreadable_empty_or_invalid_local_secret_file_reports_local_server_error() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing-secret");
    let empty = dir.path().join("empty-secret");
    std::fs::write(&empty, "   \n\t").unwrap();
    let control_char = dir.path().join("invalid-secret");
    std::fs::write(&control_char, "secret\x07value").unwrap();

    for path in [missing, empty, control_char] {
        let fake = FakeJamfPro::start().await;
        let config = Config::fixture(WORKSPACE, fake.origin.clone(), path);
        let collected = observe(
            &config,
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
            collected.receipt.inputs.computers_error,
            Some(SourceError::SecretUnreadable)
        );
        assert_eq!(
            collected.receipt.filevault.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            collected.receipt.antimalware.outcome,
            Outcome::InsufficientEvidence
        );
        for reason in [
            &collected.receipt.filevault.reason,
            &collected.receipt.antimalware.reason,
        ] {
            let lower = reason.to_ascii_lowercase();
            assert!(
                lower.contains("secret file") && lower.contains("server"),
                "expected local secret file reason, got: {reason}"
            );
            assert!(
                !lower.contains("rejected"),
                "must not claim Jamf Pro rejected credentials, got: {reason}"
            );
        }
        let fv_check = rules::filevault_result(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.receipt.filevault,
            &collected.filevault_settings,
            collected.started_at,
        );
        let fv_obs = fv_check
            .observations()
            .iter()
            .find(|obs| obs.key == "collection-error")
            .unwrap();
        assert!(fv_obs.detail.to_ascii_lowercase().contains("secret file"));
        assert!(!fv_obs.detail.to_ascii_lowercase().contains("rejected"));
        let am_check = rules::antimalware_result(
            WORKSPACE,
            &collected.receipt.inputs,
            &collected.receipt.antimalware,
            &collected.antimalware_settings,
            collected.started_at,
        );
        let am_obs = am_check
            .observations()
            .iter()
            .find(|obs| obs.key == "collection-error")
            .unwrap();
        assert!(am_obs.detail.to_ascii_lowercase().contains("secret file"));
        assert!(!am_obs.detail.to_ascii_lowercase().contains("rejected"));
        assert_eq!(fake.token_hits(), 0);
        assert_eq!(fake.inventory_hits(), 0);
    }
}

#[tokio::test]
async fn fetch_page_does_not_retry_5xx_responses() {
    for status in [
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::GATEWAY_TIMEOUT,
    ] {
        let fake = FakeJamfPro::start().await;
        fake.set_page(0, vec![Page::status(status)]);
        let collected =
            collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
        assert_eq!(
            collected.receipt.inputs.computers_error,
            Some(SourceError::Unavailable),
            "status {status}"
        );
        assert_eq!(fake.inventory_hits(), 1, "must not retry {status}");
    }
}

#[tokio::test]
async fn unset_settings_record_setting_not_set_and_keep_run_complete() {
    let fake = FakeJamfPro::start().await;
    fake.all_passing();

    // 1. Fresh-workspace unset defaults record SettingNotSet with exact required keys (never
    // optional excluded_computer_group_ids) and keep the healthy run complete.
    let collected = collect_with(
        &fake,
        &FileVaultParameters::default(),
        &AntimalwareParameters::default(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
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
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        collected.receipt.antimalware.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );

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
    for check in [&fv_check, &am_check] {
        assert_eq!(
            check.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster)
        );
        assert!(
            !check
                .blocking_settings()
                .iter()
                .any(|key| key == EXCLUDED_COMPUTER_GROUP_IDS.key)
        );
        let verified = portable::export(WORKSPACE, check)
            .unwrap()
            .replay_judged(rules::RULES, &rules::JUDGES)
            .unwrap();
        assert_eq!(verified.outcome, check.outcome());
    }
    assert_eq!(
        fv_check.blocking_settings(),
        [MAX_DAYS_SINCE_INVENTORY_REPORT.key]
    );
    assert_eq!(
        am_check.blocking_settings(),
        [
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
        ]
    );
    assert!(super::run_complete(&collected, &fv_check, &am_check));

    // 2. Confirmed-empty optional excluded_computer_group_ids is never blamed alongside
    // confirmed-empty required approved_antimalware_applications.
    let (_dir, file) = secret_file();
    let config = Config::fixture(WORKSPACE, fake.origin.clone(), file);
    let fv_settings = Settings::defaults(FILEVAULT_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        );
    let am_settings = Settings::defaults(ANTIMALWARE_PARAMETERS.parameters)
        .with(
            EXCLUDED_COMPUTER_GROUP_IDS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            MAX_DAYS_SINCE_INVENTORY_REPORT.key,
            SettingValue::Days { days: 7 },
        )
        .with(
            APPROVED_ANTIMALWARE_APPLICATIONS.key,
            SettingValue::Names { names: Vec::new() },
        );
    let confirmed_empty = observe(&config, &fv_settings, &am_settings, super::deadline()).await;
    let fv_confirmed = rules::filevault_result(
        WORKSPACE,
        &confirmed_empty.receipt.inputs,
        &confirmed_empty.receipt.filevault,
        &confirmed_empty.filevault_settings,
        confirmed_empty.started_at,
    );
    let am_confirmed = rules::antimalware_result(
        WORKSPACE,
        &confirmed_empty.receipt.inputs,
        &confirmed_empty.receipt.antimalware,
        &confirmed_empty.antimalware_settings,
        confirmed_empty.started_at,
    );
    assert_eq!(
        am_confirmed.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        am_confirmed.blocking_settings(),
        [APPROVED_ANTIMALWARE_APPLICATIONS.key]
    );
    assert!(super::run_complete(
        &confirmed_empty,
        &fv_confirmed,
        &am_confirmed
    ));

    // 3. A real provider failure keeps the run incomplete even with unset settings.
    let failing = FakeJamfPro::start().await;
    failing.set_page(0, vec![Page::status(StatusCode::INTERNAL_SERVER_ERROR)]);
    let failed = collect_with(
        &failing,
        &FileVaultParameters::default(),
        &AntimalwareParameters::default(),
    )
    .await;
    let failed_fv = rules::filevault_result(
        WORKSPACE,
        &failed.receipt.inputs,
        &failed.receipt.filevault,
        &failed.filevault_settings,
        failed.started_at,
    );
    let failed_am = rules::antimalware_result(
        WORKSPACE,
        &failed.receipt.inputs,
        &failed.receipt.antimalware,
        &failed.antimalware_settings,
        failed.started_at,
    );
    assert!(!super::run_complete(&failed, &failed_fv, &failed_am));
}

#[tokio::test]
async fn device_roster_maps_managed_macs_and_fails_closed() {
    let fake = FakeJamfPro::start().await;
    fake.set_page(
        0,
        vec![Page::ok(inventory_page(
            2,
            vec![
                computer_json(
                    "201",
                    "macbook-pro-201.corp.example",
                    "priya@northwind.example",
                    true,
                    Some(1),
                    Some("ENCRYPTED"),
                    Some(100),
                    &[],
                    vec![falcon_app()],
                ),
                computer_json(
                    "202",
                    "unmanaged-mac-202.corp.example",
                    "contractor@northwind.example",
                    false,
                    Some(1),
                    Some("UNENCRYPTED"),
                    Some(0),
                    &[],
                    vec![],
                ),
            ],
        ))],
    );
    let collected = collect_with(&fake, &filevault_parameters(), &antimalware_parameters()).await;
    let roster = rules::device_roster(&collected.receipt.inputs);
    assert!(roster.complete);
    assert_eq!(roster.devices.len(), 1);
    assert_eq!(roster.devices[0].id, "201");
    assert_eq!(roster.devices[0].serial_number.as_deref(), Some("C02SN201"));
    assert_eq!(
        roster.devices[0].hostname.as_deref(),
        Some("macbook-pro-201.corp.example")
    );
    assert_eq!(roster.devices[0].entra_device_id, None);
    assert_eq!(
        roster.devices[0].platform,
        open_compliance_connectors::device_roster::Platform::Macos
    );
    assert_eq!(roster.devices[0].source_platform.as_deref(), Some("macOS"));

    // Missing remoteManagement.managed flag fails closed (complete = false, devices = []).
    let mut missing_managed = collected.receipt.inputs.clone();
    missing_managed.computers[0].managed = None;
    let unknown_roster = rules::device_roster(&missing_managed);
    assert!(!unknown_roster.complete);
    assert!(unknown_roster.devices.is_empty());

    // Inventory error fails closed (complete = false, devices = []).
    let mut errored = collected.receipt.inputs.clone();
    errored.computers_error = Some(SourceError::PaginationGap);
    let errored_roster = rules::device_roster(&errored);
    assert!(!errored_roster.complete);
    assert!(errored_roster.devices.is_empty());
}
