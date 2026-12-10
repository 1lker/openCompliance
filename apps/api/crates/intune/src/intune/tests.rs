//! Unit and synthetic fixture tests for the Microsoft Intune connector (`IAN-221`, `IAN-524`).
//! Covers all four critical checks, every acceptance condition, error classification (401 vs 403
//! naming the exact permission vs 429 vs failed page), operator parameter normalization, checked
//! arithmetic, secret/recovery-key redaction, and offline portable export replay.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use chrono::{DateTime, Duration, Utc};
use open_compliance_entra::entra::{
    Credentials,
    source::{Fetch, SourceError as GraphError},
};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::{
    Config, Failure,
    collect::{
        IntuneGraph, SourceError, compliance_policies_url, decode_graph_response,
        managed_devices_url, parse_windows_protection_state, policy_device_statuses_url,
        policy_setting_summaries_url, retry_after, windows_protection_state_url,
    },
    constants::{
        CONFIGURATION_READ, CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS, GraphOs, MANAGED_DEVICES_READ,
        OwnerType, Platform, ProductStatusVerdict, assess_defender_product_status,
        classify_graph_os, is_antimalware_setting_name, is_windows10_compliance_policy,
    },
    observe_with_fetch, observe_with_fetch_until,
    rules::{
        self, ANTIMALWARE_POLICY, ANTIMALWARE_POLICY_PARAMETERS, ANTIMALWARE_POLICY_V1,
        AntimalwarePolicyParameters, AntimalwareStanding, CATALOG_DEFENDER_TAMPER_PROTECTION,
        CATALOG_DISK_ENCRYPTION, DEFENDER_PROTECTION_PARAMETERS, DEFENDER_PROTECTION_STATE,
        DEFENDER_PROTECTION_STATE_V1, DEFENDER_TAMPER_PARAMETERS, DEFENDER_TAMPER_PROTECTION,
        DISK_ENCRYPTION, DISK_ENCRYPTION_PARAMETERS, DefenderProtectionParameters,
        DefenderStanding, DefenderTamperParameters, DiskEncryptionParameters,
        DiskEncryptionStanding, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES, INCLUDED_PLATFORMS,
        JUDGES, MAX_DAYS_SINCE_LAST_SYNC, Outcome, RECEIPT_V1_VERSION, RECEIPT_V2_VERSION,
        RECEIPT_VERSION, RULES, Receipt, RuleSettings, SELECTED_COMPLIANCE_POLICY_IDS, V1_RULES,
        granted_permissions,
    },
    run_health,
    test_support::{
        CLIENT_ID, DEV_LAB_EXCLUDED, DEV_MAC_OK, DEV_WIN_NULL_ENC, DEV_WIN_OK, DEV_WIN_STALE,
        DEV_WIN_UNENCRYPTED, FAKE_FILEVAULT_KEY, FAKE_RECOVERY_KEY, FakeGraph, POLICY_WIN_AV,
        TENANT_ID, antimalware_setting_summaries_json, compliance_policy_json, configured_settings,
        managed_device_json, passing_graph, policy_status_json, protection_state_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        Observation, Outcome as ContractOutcome, Target, health::HealthState, portable,
    },
    test_settings::{Settings, Value as SettingValue},
};

fn private_policy() -> AccessPolicy {
    AccessPolicy::new("http://localhost:3000", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("http://localhost:3000", true, true).unwrap()
}

fn assert_all_replay(workspace: &str, collected: &super::Collected) {
    let replayed = collected
        .receipt
        .replay()
        .expect("receipt replays cleanly offline");
    assert_eq!(replayed.overall, collected.receipt.overall_outcome());
    assert_eq!(
        replayed.disk_encryption,
        collected.receipt.disk_encryption.outcome
    );
    assert_eq!(
        replayed.antimalware_policy,
        collected.receipt.antimalware_policy.outcome
    );
    assert_eq!(
        replayed.defender_protection_state,
        collected.receipt.defender_protection_state.outcome
    );
    assert_eq!(
        replayed.defender_tamper_protection,
        collected
            .receipt
            .defender_tamper_protection
            .as_ref()
            .map(|assessment| assessment.outcome)
    );

    let checks = rules::results(
        workspace,
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    for check in checks.all() {
        let bundle = portable::export(workspace, check).unwrap();
        let verified = bundle
            .replay_judged(RULES, &JUDGES)
            .expect("portable bundle replays offline with judge");
        assert_eq!(verified.outcome, check.outcome());
    }
}

#[test]
fn config_from_settings_validates_tenant_client_credentials_and_boundaries() {
    let empty = Config::from_settings(&private_policy(), true, |_| None).unwrap();
    assert!(empty.is_none());

    let valid_secret = |key: &str| match key {
        "OPEN_COMPLIANCE_INTUNE_WORKSPACE" => Some("acme".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_TENANT_ID" => Some(TENANT_ID.to_ascii_uppercase()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_ID" => Some(CLIENT_ID.to_ascii_uppercase()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" => {
            Some("/run/secrets/intune_secret".to_owned())
        }
        _ => None,
    };
    assert!(Config::from_settings(&demo_policy(), true, valid_secret).is_err());
    assert!(Config::from_settings(&private_policy(), false, valid_secret).is_err());

    let loaded = Config::from_settings(&private_policy(), true, valid_secret)
        .unwrap()
        .expect("config loaded");
    assert_eq!(loaded.workspace(), "acme");
    assert_eq!(loaded.tenant_id(), TENANT_ID);
    assert_eq!(loaded.credentials().client_id(), CLIENT_ID);
    assert_eq!(loaded.credential_file(), "/run/secrets/intune_secret");
    assert!(matches!(
        loaded.credentials(),
        Credentials::ClientSecret { .. }
    ));

    let valid_cert = |key: &str| match key {
        "OPEN_COMPLIANCE_INTUNE_WORKSPACE" => Some("acme".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_TENANT_ID" => Some(TENANT_ID.to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" => {
            Some("/run/secrets/intune_cert.pem".to_owned())
        }
        _ => None,
    };
    let cert_cfg = Config::from_settings(&private_policy(), true, valid_cert)
        .unwrap()
        .expect("cert config loaded");
    assert!(matches!(
        cert_cfg.credentials(),
        Credentials::ClientCertificate { .. }
    ));

    // Rejects both secret and certificate set at once.
    let both = |key: &str| match key {
        "OPEN_COMPLIANCE_INTUNE_WORKSPACE" => Some("acme".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_TENANT_ID" => Some(TENANT_ID.to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" => Some("/a".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" => Some("/b".to_owned()),
        _ => None,
    };
    assert!(Config::from_settings(&private_policy(), true, both).is_err());

    // Rejects non-GUID tenant ID.
    let bad_tenant = |key: &str| match key {
        "OPEN_COMPLIANCE_INTUNE_WORKSPACE" => Some("acme".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_TENANT_ID" => Some("not-a-guid".to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_ID" => Some(CLIENT_ID.to_owned()),
        "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" => Some("/a".to_owned()),
        _ => None,
    };
    assert!(Config::from_settings(&private_policy(), true, bad_tenant).is_err());
}

#[tokio::test]
async fn all_devices_encrypted_compliant_and_protected_pass_and_drop_recovery_keys() {
    let now = Utc::now();
    let graph = passing_graph(now);
    let settings = configured_settings();
    let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;

    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.disk_encryption.in_scope, 2);
    assert_eq!(collected.receipt.disk_encryption.encrypted, 2);
    assert_eq!(collected.receipt.disk_encryption.not_encrypted, 0);
    assert_eq!(collected.receipt.disk_encryption.undecided, 0);
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::Passed
    );
    assert_eq!(collected.receipt.antimalware_policy.in_scope, 1);
    assert_eq!(collected.receipt.antimalware_policy.compliant, 1);
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(collected.receipt.defender_protection_state.in_scope, 1);
    assert_eq!(collected.receipt.defender_protection_state.protected, 1);
    let tamper = collected
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("defender tamper protection assessment recorded");
    assert_eq!(tamper.outcome, Outcome::Passed);
    assert_eq!(tamper.in_scope, 1);
    assert_eq!(tamper.protected, 1);
    assert_eq!(tamper.unprotected, 0);
    assert_eq!(tamper.undecided, 0);
    let win_tamper = tamper
        .devices
        .iter()
        .find(|device| device.id == DEV_WIN_OK)
        .expect("windows device in tamper protection receipt");
    assert_eq!(win_tamper.device_name.as_deref(), Some("LAPTOP-WIN-01"));
    assert_eq!(win_tamper.serial_number.as_deref(), Some("SN-WIN-01"));
    assert_eq!(win_tamper.os_version.as_deref(), Some("10.0.22631.4460"));
    assert!(win_tamper.last_sync_date_time.is_some());
    assert_eq!(win_tamper.tamper_protection_enabled, Some(true));
    assert_eq!(collected.receipt.overall_outcome(), Outcome::Passed);
    assert_eq!(collected.health.state, HealthState::Verified);

    // Per-device receipt contains required fields and never contains recovery keys.
    let win = collected
        .receipt
        .disk_encryption
        .devices
        .iter()
        .find(|device| device.id == DEV_WIN_OK)
        .expect("windows device in receipt");
    assert_eq!(win.device_name.as_deref(), Some("LAPTOP-WIN-01"));
    assert_eq!(win.serial_number.as_deref(), Some("SN-WIN-01"));
    assert_eq!(win.operating_system.as_deref(), Some("Windows"));
    assert_eq!(win.os_version.as_deref(), Some("10.0.22631.4460"));
    assert_eq!(win.is_encrypted, Some(true));
    assert_eq!(
        win.user_principal_name.as_deref(),
        Some("priya.shah@northwind.example")
    );
    assert!(win.last_sync_date_time.is_some());

    let serialized_receipt = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!serialized_receipt.contains(FAKE_RECOVERY_KEY));
    assert!(!serialized_receipt.contains(FAKE_FILEVAULT_KEY));
    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    for check in checks.all() {
        let serialized_check = serde_json::to_string(check).unwrap();
        assert!(!serialized_check.contains(FAKE_RECOVERY_KEY));
        assert!(!serialized_check.contains(FAKE_FILEVAULT_KEY));
    }

    assert_all_replay("acme", &collected);
}

#[tokio::test]
async fn one_unencrypted_device_fails_disk_encryption_and_replays() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);
    let graph = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                DEV_WIN_UNENCRYPTED,
                "LAPTOP-WIN-03",
                "SN-WIN-03",
                "Windows",
                "10.0.22631.4460",
                Some(false),
                "sam@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![
                policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                policy_status_json(
                    DEV_WIN_UNENCRYPTED,
                    "LAPTOP-WIN-03",
                    "sam@northwind.example",
                    "compliant",
                    Some(recent),
                ),
            ],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            DEV_WIN_UNENCRYPTED,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );

    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.disk_encryption.encrypted, 1);
    assert_eq!(collected.receipt.disk_encryption.not_encrypted, 1);
    let failing = collected
        .receipt
        .disk_encryption
        .devices
        .iter()
        .find(|device| device.id == DEV_WIN_UNENCRYPTED)
        .unwrap();
    assert_eq!(failing.standing, DiskEncryptionStanding::NotEncrypted);
    assert_eq!(failing.outcome, Some(Outcome::Failed));
    assert_eq!(collected.receipt.overall_outcome(), Outcome::Failed);
    assert_all_replay("acme", &collected);
}

#[tokio::test]
async fn null_is_encrypted_and_stale_sync_are_insufficient_evidence_never_pass() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);
    let stale = now - Duration::days(15);

    // Case A: isEncrypted == null -> insufficient_evidence
    let graph_null = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_NULL_ENC,
            "LAPTOP-NULL-04",
            "SN-04",
            "Windows",
            "10.0.22631.4460",
            None,
            "alex@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_NULL_ENC,
                "LAPTOP-NULL-04",
                "alex@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_NULL_ENC,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let collected_null = observe_with_fetch(&graph_null, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        collected_null.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_null.receipt.disk_encryption.devices[0].standing,
        DiskEncryptionStanding::EncryptionUnknown
    );
    assert_all_replay("acme", &collected_null);

    // Case B: stale lastSyncDateTime (> 7 days) -> insufficient_evidence even if isEncrypted=true
    let graph_stale = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_STALE,
            "LAPTOP-STALE-05",
            "SN-05",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "pat@northwind.example",
            Some(stale),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_STALE,
                "LAPTOP-STALE-05",
                "pat@northwind.example",
                "compliant",
                Some(stale),
            )],
        )
        .with_protection_state(
            DEV_WIN_STALE,
            protection_state_json(Some(true), Some(true), Some(true), Some(false), Some(stale)),
        );
    let collected_stale = observe_with_fetch(&graph_stale, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        collected_stale.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_stale.receipt.disk_encryption.devices[0].standing,
        DiskEncryptionStanding::SyncStale
    );
    assert_eq!(
        collected_stale.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_stale.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_all_replay("acme", &collected_stale);

    // Case C: Microsoft Graph zero-date sentinel 0001-01-01T00:00:00Z -> stale/insufficient_evidence
    let sentinel = DateTime::parse_from_rfc3339("0001-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let graph_sentinel = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_STALE,
            "LAPTOP-NEVER-SYNCED",
            "SN-06",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "pat@northwind.example",
            Some(sentinel),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(POLICY_WIN_AV, vec![])
        .with_protection_state(DEV_WIN_STALE, json!({}));
    let collected_sentinel =
        observe_with_fetch(&graph_sentinel, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        collected_sentinel.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_all_replay("acme", &collected_sentinel);
}

#[tokio::test]
async fn antimalware_policy_non_compliant_unassigned_and_missing_policy_cases() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    // Non-compliant status -> Failed
    let non_compliant = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "nonCompliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res = observe_with_fetch(&non_compliant, TENANT_ID, &configured_settings()).await;
    assert_eq!(res.receipt.antimalware_policy.outcome, Outcome::Failed);
    assert_eq!(
        res.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::NonCompliant
    );
    assert_all_replay("acme", &res);

    // Explicit matched `status: "notAssigned"` -> Failed (NotAssigned).
    let explicit_not_assigned = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "notAssigned",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_not_assigned =
        observe_with_fetch(&explicit_not_assigned, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_not_assigned.receipt.antimalware_policy.outcome,
        Outcome::Failed
    );
    assert_eq!(
        res_not_assigned.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::NotAssigned
    );
    assert_all_replay("acme", &res_not_assigned);

    // No matched status row returned by Graph -> InsufficientEvidence (StatusUndecided, named),
    // never false NotAssigned.
    let absent_status = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(POLICY_WIN_AV, vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_absent = observe_with_fetch(&absent_status, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_absent.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res_absent.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::StatusUndecided
    );
    assert!(
        res_absent.receipt.antimalware_policy.devices[0]
            .reason
            .contains(DEV_WIN_OK)
    );
    assert_all_replay("acme", &res_absent);

    // Selected policy does not exist in tenant -> InsufficientEvidence naming the policy
    let missing_policy = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_missing = observe_with_fetch(&missing_policy, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_missing.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res_missing.receipt.antimalware_policy.missing_policy_ids,
        vec![POLICY_WIN_AV.to_owned()]
    );
    assert_all_replay("acme", &res_missing);
}

#[tokio::test]
async fn defender_protection_state_fails_when_any_protection_is_off_and_undecided_when_empty() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    for (case, malware, realtime, tamper, sig_overdue) in [
        (
            "malware off",
            Some(false),
            Some(true),
            Some(true),
            Some(false),
        ),
        (
            "realtime off",
            Some(true),
            Some(false),
            Some(true),
            Some(false),
        ),
        (
            "tamper off",
            Some(true),
            Some(true),
            Some(false),
            Some(false),
        ),
        (
            "signatures overdue",
            Some(true),
            Some(true),
            Some(true),
            Some(true),
        ),
    ] {
        let graph = FakeGraph::new()
            .with_managed_devices(vec![managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            )])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
            .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_protection_state(
                DEV_WIN_OK,
                protection_state_json(malware, realtime, tamper, sig_overdue, Some(recent)),
            );
        let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;
        assert_eq!(
            collected.receipt.defender_protection_state.outcome,
            Outcome::Failed,
            "case: {case}"
        );
        assert_eq!(
            collected.receipt.defender_protection_state.devices[0].standing,
            DefenderStanding::ProtectionOff,
            "case: {case}"
        );
        assert_all_replay("acme", &collected);
    }

    // Empty / 404 windowsProtectionState (e.g. third-party AV) -> InsufficientEvidence
    let graph_empty = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        );
    let collected_empty = observe_with_fetch(&graph_empty, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        collected_empty.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_empty.receipt.defender_protection_state.devices[0].standing,
        DefenderStanding::ProtectionStateMissing
    );
    assert_all_replay("acme", &collected_empty);
}

#[tokio::test]
async fn error_classification_distinguishes_missing_permission_401_and_429() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    // Missing DeviceManagementConfiguration.Read.All (403 on compliance policies only)
    let missing_config_perm = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .err(compliance_policies_url(), GraphError::Refused)
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_403 = observe_with_fetch(&missing_config_perm, TENANT_ID, &configured_settings()).await;
    assert_eq!(res_403.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(
        res_403.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(
        res_403.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res_403.receipt.antimalware_policy.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        res_403.receipt.inputs.missing_permissions,
        vec![CONFIGURATION_READ.to_owned()]
    );
    assert_eq!(
        granted_permissions(&res_403.receipt.inputs),
        [
            (MANAGED_DEVICES_READ, Some(true)),
            (CONFIGURATION_READ, Some(false)),
        ]
    );
    let checks_403 = rules::results(
        "acme",
        &res_403.receipt,
        &res_403.settings,
        res_403.started_at,
    );
    assert!(
        checks_403
            .antimalware_policy
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(CONFIGURATION_READ))
    );
    assert_all_replay("acme", &res_403);

    // Missing DeviceManagementManagedDevices.Read.All (403 on managedDevices)
    let missing_devices_perm = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Refused)
        .with_compliance_policies(vec![]);
    let res_dev_403 =
        observe_with_fetch(&missing_devices_perm, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_dev_403.receipt.disk_encryption.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert!(
        res_dev_403
            .receipt
            .inputs
            .missing_permissions
            .contains(&MANAGED_DEVICES_READ.to_owned())
    );
    let checks_dev_403 = rules::results(
        "acme",
        &res_dev_403.receipt,
        &res_dev_403.settings,
        res_dev_403.started_at,
    );
    assert!(
        checks_dev_403
            .disk_encryption
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(MANAGED_DEVICES_READ))
    );

    // Expired credential (HTTP 401 -> Unauthorized) is NOT classified as MissingPermission!
    let expired = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Unauthorized)
        .err(compliance_policies_url(), GraphError::Unauthorized);
    let res_401 = observe_with_fetch(&expired, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_401.receipt.inputs.managed_devices_error,
        Some(SourceError::ExpiredCredential)
    );
    assert!(res_401.receipt.inputs.missing_permissions.is_empty());
    assert_eq!(
        res_401.receipt.disk_encryption.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(res_401.failure, Some(Failure::Refused));
    assert_eq!(res_401.health.state, HealthState::Revoked);
    assert_eq!(res_401.health.reason, None);
    let health_refused = run_health(&res_401.receipt.inputs, Some(Failure::Refused));
    assert_eq!(health_refused.state, HealthState::Revoked);
    assert_eq!(health_refused.reason, None);
    assert_all_replay("acme", &res_401);

    // HTTP 429 rate limit -> RateLimit with documented Microsoft limits
    let throttled = FakeGraph::new()
        .err(managed_devices_url(), GraphError::RateLimited)
        .err(compliance_policies_url(), GraphError::RateLimited);
    let res_429 = observe_with_fetch(&throttled, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_429.receipt.inputs.managed_devices_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        res_429.receipt.disk_encryption.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(res_429.health.state, HealthState::Degraded);
    assert_eq!(res_429.health.reason, Some(CoverageReason::RateLimit));
    let checks_429 = rules::results(
        "acme",
        &res_429.receipt,
        &res_429.settings,
        res_429.started_at,
    );
    assert!(
        checks_429
            .disk_encryption
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("4000") && obs.detail.contains("2000"))
    );
    assert_all_replay("acme", &res_429);
}

#[tokio::test]
async fn pagination_succeeds_across_pages_and_failed_or_looped_page_is_insufficient_evidence() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let page2_url =
        "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=p2";

    // Two complete pages pass.
    let multi_ok = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_OK, "LAPTOP-WIN-01", "SN-01", "Windows", "10.0.22631.4460",
                    Some(true), "priya@northwind.example", Some(recent), "company"
                )],
                "@odata.nextLink": page2_url,
            }),
        )
        .ok(
            page2_url,
            json!({
                "value": [managed_device_json(
                    DEV_MAC_OK, "MACBOOK-02", "SN-02", "macOS", "15.2",
                    Some(true), "omar@northwind.example", Some(recent), "company"
                )],
            }),
        )
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_ok = observe_with_fetch(&multi_ok, TENANT_ID, &configured_settings()).await;
    assert_eq!(res_ok.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(res_ok.receipt.disk_encryption.encrypted, 2);
    assert_all_replay("acme", &res_ok);

    // Page 2 fails with 500 -> FailedPage / PaginationGap -> InsufficientEvidence (never pass).
    let failed_page2 = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_OK, "LAPTOP-WIN-01", "SN-01", "Windows", "10.0.22631.4460",
                    Some(true), "priya@northwind.example", Some(recent), "company"
                )],
                "@odata.nextLink": page2_url,
            }),
        )
        .err(page2_url, GraphError::Unavailable)
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_gap = observe_with_fetch(&failed_page2, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_gap.receipt.inputs.managed_devices_error,
        Some(SourceError::FailedPage)
    );
    assert_eq!(
        res_gap.receipt.disk_encryption.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        res_gap.receipt.disk_encryption.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        res_gap.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_all_replay("acme", &res_gap);

    // Page 1 shows an unencrypted device, page 2 fails -> failure stays Failed on partial coverage.
    let fail_then_gap = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_UNENCRYPTED, "LAPTOP-UNENC", "SN-03", "Windows", "10.0.22631.4460",
                    Some(false), "sam@northwind.example", Some(recent), "company"
                )],
                "@odata.nextLink": page2_url,
            }),
        )
        .err(page2_url, GraphError::Unavailable)
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(POLICY_WIN_AV, vec![])
        .with_protection_state(DEV_WIN_UNENCRYPTED, json!({}));
    let res_partial_fail =
        observe_with_fetch(&fail_then_gap, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_partial_fail.receipt.disk_encryption.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        res_partial_fail.receipt.disk_encryption.outcome,
        Outcome::Failed
    );
    assert_all_replay("acme", &res_partial_fail);

    // Off-host @odata.nextLink -> rejected as PaginationGap.
    let off_host = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_OK, "LAPTOP-WIN-01", "SN-01", "Windows", "10.0.22631.4460",
                    Some(true), "priya@northwind.example", Some(recent), "company"
                )],
                "@odata.nextLink": "https://evil.example/v1.0/deviceManagement/managedDevices",
            }),
        )
        .with_compliance_policies(vec![]);
    let res_off_host = observe_with_fetch(&off_host, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        res_off_host.receipt.disk_encryption.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_eq!(
        res_off_host.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn unset_operator_parameters_are_insufficient_and_inputs_are_normalized() {
    let now = Utc::now();
    let graph = passing_graph(now);

    // Default settings leave all operator parameters unset (including max_days_since_last_sync).
    let unset = observe_with_fetch(&graph, TENANT_ID, &RuleSettings::defaults()).await;
    assert_eq!(unset.failure, None);
    assert_eq!(unset.health.state, HealthState::Verified);
    assert!(unset.receipt.coverage_complete());
    assert_eq!(
        unset.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset
            .receipt
            .defender_tamper_protection
            .as_ref()
            .expect("tamper assessment present")
            .outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unset.receipt.disk_encryption.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset.receipt.antimalware_policy.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset.receipt.defender_protection_state.coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset
            .receipt
            .defender_tamper_protection
            .as_ref()
            .expect("tamper assessment present")
            .coverage_reasons,
        [CoverageReason::SettingNotSet]
    );
    assert!(
        unset
            .receipt
            .disk_encryption
            .missing_parameters
            .contains(&"maxDaysSinceLastSync".to_owned())
    );
    let unset_checks = rules::results("acme", &unset.receipt, &unset.settings, unset.started_at);
    for check in unset_checks.all() {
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
                .any(|key| key == EXCLUDED_DEVICE_IDS.key)
        );
    }
    assert_eq!(
        unset_checks.disk_encryption.blocking_settings(),
        [
            MAX_DAYS_SINCE_LAST_SYNC.key,
            INCLUDED_OWNER_TYPES.key,
            INCLUDED_PLATFORMS.key,
        ]
    );
    assert_eq!(
        unset_checks.antimalware_policy.blocking_settings(),
        [
            SELECTED_COMPLIANCE_POLICY_IDS.key,
            MAX_DAYS_SINCE_LAST_SYNC.key,
            INCLUDED_OWNER_TYPES.key,
        ]
    );
    assert_eq!(
        unset_checks.defender_protection_state.blocking_settings(),
        [MAX_DAYS_SINCE_LAST_SYNC.key, INCLUDED_OWNER_TYPES.key]
    );
    assert_eq!(
        unset_checks.defender_tamper_protection.blocking_settings(),
        [MAX_DAYS_SINCE_LAST_SYNC.key, INCLUDED_OWNER_TYPES.key]
    );
    assert_all_replay("acme", &unset);

    // A real Graph error still marks coverage incomplete even when parameters are unset.
    let failing_graph = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Unavailable)
        .with_compliance_policies(Vec::new());
    let failed_unset =
        observe_with_fetch(&failing_graph, TENANT_ID, &RuleSettings::defaults()).await;
    assert!(!failed_unset.receipt.coverage_complete());

    // Normalization: mixed case, whitespace, duplicates normalize to sorted lowercase unique form.
    let messy_owners = INCLUDED_OWNER_TYPES.normalized(SettingValue::Names {
        names: vec![
            " Company ".to_owned(),
            "PERSONAL".to_owned(),
            "company".to_owned(),
        ],
    });
    assert_eq!(
        messy_owners,
        SettingValue::Names {
            names: vec!["company".to_owned(), "personal".to_owned()],
        }
    );
    let messy_platforms = INCLUDED_PLATFORMS.normalized(SettingValue::Names {
        names: vec![
            " Windows ".to_owned(),
            "macOS".to_owned(),
            "WINDOWS".to_owned(),
        ],
    });
    assert_eq!(
        messy_platforms,
        SettingValue::Names {
            names: vec!["macos".to_owned(), "windows".to_owned()],
        }
    );
    let messy_excluded = EXCLUDED_DEVICE_IDS.normalized(SettingValue::Names {
        names: vec![
            format!(" {} ", DEV_LAB_EXCLUDED.to_ascii_uppercase()),
            DEV_LAB_EXCLUDED.to_owned(),
        ],
    });
    assert_eq!(
        messy_excluded,
        SettingValue::Names {
            names: vec![DEV_LAB_EXCLUDED.to_owned()],
        }
    );
    let messy_policies = SELECTED_COMPLIANCE_POLICY_IDS.normalized(SettingValue::Names {
        names: vec![
            format!("  {} ", POLICY_WIN_AV.to_ascii_uppercase()),
            POLICY_WIN_AV.to_owned(),
        ],
    });
    assert_eq!(
        messy_policies,
        SettingValue::Names {
            names: vec![POLICY_WIN_AV.to_owned()],
        }
    );

    let normalized_settings = Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
        .with(
            MAX_DAYS_SINCE_LAST_SYNC.key,
            SettingValue::Days { days: 30 },
        )
        .with(INCLUDED_OWNER_TYPES.key, messy_owners)
        .with(INCLUDED_PLATFORMS.key, messy_platforms)
        .with(EXCLUDED_DEVICE_IDS.key, messy_excluded);
    assert!(normalized_settings.conforms(DISK_ENCRYPTION_PARAMETERS.parameters));
    let parsed = DiskEncryptionParameters::from_settings(&normalized_settings);
    assert_eq!(
        parsed.included_owner_types,
        Some(vec![OwnerType::Company, OwnerType::Personal])
    );
    assert_eq!(
        parsed.included_platforms,
        Some(vec![Platform::Windows, Platform::Macos])
    );
    assert_eq!(
        parsed.excluded_device_ids,
        vec![DEV_LAB_EXCLUDED.to_owned()]
    );
}

#[test]
fn replay_judges_reject_overflowing_counts_and_tampered_settings() {
    let now = Utc::now();
    let settings = configured_settings();

    // Overflowing counts in DiskEncryptionJudged (u32::MAX + 1) are rejected by checked_add.
    let overflow_disk = json!({
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "buckets": [{
            "ownerType": "company",
            "platform": "windows",
            "encrypted": u32::MAX,
            "oldestEncryptedSyncAt": (now - Duration::hours(1)).to_rfc3339(),
            "notEncrypted": 1,
            "newestNotEncryptedSyncAt": (now - Duration::hours(1)).to_rfc3339(),
            "undecided": 0
        }]
    });
    let disk_judge = JUDGES
        .iter()
        .find(|judge| judge.rule_id == DISK_ENCRYPTION.id)
        .unwrap();
    assert_eq!(
        (disk_judge.judge)(&portable::Judged {
            settings: settings.disk_encryption.clone(),
            judged: &overflow_disk,
            finished_at: now,
        }),
        None
    );

    // Mismatched excluded_device_ids between settings and judged is rejected.
    let mismatched_excluded = json!({
        "excludedDeviceIds": [],
        "buckets": [{
            "ownerType": "company",
            "platform": "windows",
            "encrypted": 1,
            "oldestEncryptedSyncAt": (now - Duration::hours(1)).to_rfc3339(),
            "notEncrypted": 0,
            "newestNotEncryptedSyncAt": null,
            "undecided": 0
        }]
    });
    assert_eq!(
        (disk_judge.judge)(&portable::Judged {
            settings: settings.disk_encryption.clone(),
            judged: &mismatched_excluded,
            finished_at: now,
        }),
        None
    );

    // Overflowing counts in AntimalwarePolicyJudged (@2 and @1) are rejected.
    let am_judge_v2 = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == ANTIMALWARE_POLICY.id
                && judge.rule_version == ANTIMALWARE_POLICY.version
        })
        .unwrap();
    let am_judge_v1 = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == ANTIMALWARE_POLICY_V1.id
                && judge.rule_version == ANTIMALWARE_POLICY_V1.version
        })
        .unwrap();
    let overflow_am_v2 = json!({
        "selectedPolicyIds": [POLICY_WIN_AV],
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "missingPolicyIds": [],
        "unverifiedPolicyIds": [],
        "allPolicyStatusesComplete": true,
        "windowsByOwner": [{
            "ownerType": "company",
            "compliant": u32::MAX,
            "oldestCompliantAt": (now - Duration::hours(1)).to_rfc3339(),
            "nonCompliant": 0,
            "newestNonCompliantAt": null,
            "undecided": 1
        }]
    });
    assert_eq!(
        (am_judge_v2.judge)(&portable::Judged {
            settings: settings.antimalware_policy.clone(),
            judged: &overflow_am_v2,
            finished_at: now,
        }),
        None
    );
    let overflow_am_v1 = json!({
        "selectedPolicyIds": [POLICY_WIN_AV],
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "missingPolicyIds": [],
        "allPolicyStatusesComplete": true,
        "windowsByOwner": [{
            "ownerType": "company",
            "compliant": u32::MAX,
            "oldestCompliantAt": (now - Duration::hours(1)).to_rfc3339(),
            "nonCompliant": 0,
            "newestNonCompliantAt": null,
            "undecided": 1
        }]
    });
    assert_eq!(
        (am_judge_v1.judge)(&portable::Judged {
            settings: settings.antimalware_policy.clone(),
            judged: &overflow_am_v1,
            finished_at: now,
        }),
        None
    );

    // Overflowing counts in DefenderProtectionJudged (@2 and @1) are rejected.
    let def_judge_v2 = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == DEFENDER_PROTECTION_STATE.id
                && judge.rule_version == DEFENDER_PROTECTION_STATE.version
        })
        .unwrap();
    let def_judge_v1 = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == DEFENDER_PROTECTION_STATE_V1.id
                && judge.rule_version == DEFENDER_PROTECTION_STATE_V1.version
        })
        .unwrap();
    let overflow_def = json!({
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "windowsByOwner": [{
            "ownerType": "company",
            "protected": u32::MAX,
            "oldestProtectedReportAt": (now - Duration::hours(1)).to_rfc3339(),
            "unprotected": 0,
            "newestUnprotectedReportAt": null,
            "undecided": 1
        }]
    });
    for def_judge in [def_judge_v2, def_judge_v1] {
        assert_eq!(
            (def_judge.judge)(&portable::Judged {
                settings: settings.defender_protection_state.clone(),
                judged: &overflow_def,
                finished_at: now,
            }),
            None
        );
    }

    // Non-conforming settings (unnormalized uppercase names) are rejected on both @2 and @1.
    let bad_settings = Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
        .with(
            SELECTED_COMPLIANCE_POLICY_IDS.key,
            SettingValue::Names {
                names: vec![POLICY_WIN_AV.to_ascii_uppercase()],
            },
        )
        .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
        .with(
            INCLUDED_OWNER_TYPES.key,
            SettingValue::Names {
                names: vec!["company".to_owned()],
            },
        );
    assert!(!bad_settings.conforms(ANTIMALWARE_POLICY_PARAMETERS.parameters));
    let valid_am_v2 = json!({
        "selectedPolicyIds": [POLICY_WIN_AV],
        "excludedDeviceIds": [],
        "missingPolicyIds": [],
        "unverifiedPolicyIds": [],
        "allPolicyStatusesComplete": true,
        "windowsByOwner": [{
            "ownerType": "company",
            "compliant": 1,
            "oldestCompliantAt": (now - Duration::hours(1)).to_rfc3339(),
            "nonCompliant": 0,
            "newestNonCompliantAt": null,
            "undecided": 0
        }]
    });
    assert_eq!(
        (am_judge_v2.judge)(&portable::Judged {
            settings: bad_settings.clone(),
            judged: &valid_am_v2,
            finished_at: now,
        }),
        None
    );
    let valid_am_v1 = json!({
        "selectedPolicyIds": [POLICY_WIN_AV],
        "excludedDeviceIds": [],
        "missingPolicyIds": [],
        "allPolicyStatusesComplete": true,
        "windowsByOwner": [{
            "ownerType": "company",
            "compliant": 1,
            "oldestCompliantAt": (now - Duration::hours(1)).to_rfc3339(),
            "nonCompliant": 0,
            "newestNonCompliantAt": null,
            "undecided": 0
        }]
    });
    assert_eq!(
        (am_judge_v1.judge)(&portable::Judged {
            settings: bad_settings,
            judged: &valid_am_v1,
            finished_at: now,
        }),
        None
    );

    // Sanity check: valid Defender judged payload returns Passed on both @2 and @1.
    let valid_def = json!({
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "windowsByOwner": [{
            "ownerType": "company",
            "protected": 1,
            "oldestProtectedReportAt": (now - Duration::hours(1)).to_rfc3339(),
            "unprotected": 0,
            "newestUnprotectedReportAt": null,
            "undecided": 0
        }]
    });
    for def_judge in [def_judge_v2, def_judge_v1] {
        assert_eq!(
            (def_judge.judge)(&portable::Judged {
                settings: settings.defender_protection_state.clone(),
                judged: &valid_def,
                finished_at: now,
            }),
            Some(ContractOutcome::Passed)
        );
    }
    assert_eq!(
        DEFENDER_PROTECTION_PARAMETERS.rule_id,
        DEFENDER_PROTECTION_STATE.id
    );
}

#[tokio::test]
async fn large_device_fleet_trims_observations_to_fit_portable_export_and_replays() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let mut devices: Vec<Value> = (0..450)
        .map(|index| {
            managed_device_json(
                &format!("dev-{index:04}"),
                &format!("LAPTOP-{index:04}"),
                &format!("SN-{index:04}"),
                "macOS",
                "15.2",
                Some(true),
                &format!("user{index}@northwind.example"),
                Some(recent),
                "company",
            )
        })
        .collect();
    devices.push(managed_device_json(
        "dev-unenc",
        "LAPTOP-UNENC",
        "SN-UNENC",
        "Windows",
        "10.0.22631.4460",
        Some(false),
        "broken@northwind.example",
        Some(recent),
        "company",
    ));
    let graph = FakeGraph::new()
        .with_managed_devices(devices)
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                "dev-unenc",
                "LAPTOP-UNENC",
                "broken@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            "dev-unenc",
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.disk_encryption.in_scope, 451);
    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits("acme", &checks.disk_encryption));
    assert_all_replay("acme", &collected);
}

#[test]
fn windows_protection_state_url_uses_graph_v1_and_never_beta() {
    let urls = [
        managed_devices_url(),
        compliance_policies_url(),
        policy_device_statuses_url(POLICY_WIN_AV),
        policy_setting_summaries_url(POLICY_WIN_AV),
        windows_protection_state_url(DEV_WIN_OK),
    ];
    for url in urls {
        assert!(
            url.starts_with("https://graph.microsoft.com/v1.0/"),
            "{url}"
        );
        assert!(!url.contains("/beta/"), "{url}");
    }
}

/// Finding 317-1: verifies Microsoft Graph v1.0 `deviceComplianceDeviceStatus` matching across
/// `{policyId}_{deviceId}_{userId}`, `{deviceId}_{userId}`, opaque GUIDs, device-group
/// `"System account"` / null UPN rows, and duplicate `(deviceDisplayName, userPrincipalName)`,
/// ensuring unmatched rows never cause false `NotAssigned` failures and compliant Windows
/// computers pass.
#[tokio::test]
async fn antimalware_policy_matches_documented_status_id_shapes_and_fails_closed_on_unmatched_rows()
{
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let recent_rfc = recent.to_rfc3339();
    let settings = configured_settings();

    // 1. `{policyId}_{deviceId}_{userId}` with normal UPN, "System account", and null UPN, plus
    //    `{deviceId}_{userId}` and opaque GUID with unique `(deviceDisplayName, userPrincipalName)`:
    //    all compliant Windows computers must PASS.
    let dev_composite = "11111111-1111-4111-8111-111111111111";
    let dev_sysacct = "22222222-2222-4222-8222-222222222222";
    let dev_userless = "33333333-3333-4333-8333-333333333333";
    let dev_opaque = "44444444-4444-4444-8444-444444444444";
    let user_guid = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    let zero_guid = "00000000-0000-0000-0000-000000000000";

    let mut userless_device = managed_device_json(
        dev_userless,
        "KIOSK-WIN-03",
        "SN-KIOSK-03",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "",
        Some(recent),
        "company",
    );
    userless_device["userPrincipalName"] = Value::Null;

    let matching_graph = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                dev_composite,
                "LAPTOP-COMP-01",
                "SN-COMP-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_sysacct,
                "LAPTOP-DEVGRP-02",
                "SN-DEVGRP-02",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "omar@northwind.example",
                Some(recent),
                "company",
            ),
            userless_device,
            managed_device_json(
                dev_opaque,
                "LAPTOP-OPAQUE-04",
                "SN-OPAQUE-04",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "lena@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![
                // `{policyId}_{deviceId}_{userId}` with standard UPN
                json!({
                    "id": format!("{POLICY_WIN_AV}_{dev_composite}_{user_guid}"),
                    "deviceDisplayName": "LAPTOP-COMP-01",
                    "userPrincipalName": "priya@northwind.example",
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
                // `{policyId}_{deviceId}_{userId}` with device-group "System account"
                json!({
                    "id": format!("{POLICY_WIN_AV}_{dev_sysacct}_{zero_guid}"),
                    "deviceDisplayName": "LAPTOP-DEVGRP-02",
                    "userPrincipalName": "System account",
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
                // `{policyId}_{deviceId}_{userId}` with null/userless UPN
                json!({
                    "id": format!("{POLICY_WIN_AV}_{dev_userless}_{zero_guid}"),
                    "deviceDisplayName": "KIOSK-WIN-03",
                    "userPrincipalName": null,
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
                // Opaque GUID status ID matched by unique `(deviceDisplayName, userPrincipalName)`
                json!({
                    "id": "c6c78124-8124-c6c7-2481-c7c62481c7c6",
                    "deviceDisplayName": "LAPTOP-OPAQUE-04",
                    "userPrincipalName": "lena@northwind.example",
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
            ],
        )
        .with_protection_state(
            dev_composite,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            dev_sysacct,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            dev_userless,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            dev_opaque,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let pass_res = observe_with_fetch(&matching_graph, TENANT_ID, &settings).await;
    assert_eq!(pass_res.receipt.antimalware_policy.outcome, Outcome::Passed);
    assert_eq!(pass_res.receipt.antimalware_policy.in_scope, 4);
    assert_eq!(pass_res.receipt.antimalware_policy.compliant, 4);
    assert_eq!(pass_res.receipt.antimalware_policy.non_compliant, 0);
    assert_eq!(pass_res.receipt.antimalware_policy.undecided, 0);
    assert_all_replay("acme", &pass_res);

    // 2. Opaque GUID status ID + device-group "System account": cannot be unambiguously matched ->
    //    InsufficientEvidence (`StatusUndecided`), NEVER `NotAssigned` / `Failed`.
    let sysacct_opaque = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![json!({
                "id": "d7d89235-9235-d7d8-3592-d8d73592d8d7",
                "deviceDisplayName": "LAPTOP-WIN-01",
                "userPrincipalName": "System account",
                "status": "compliant",
                "lastReportedDateTime": recent_rfc,
            })],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_sysacct = observe_with_fetch(&sysacct_opaque, TENANT_ID, &settings).await;
    assert_eq!(
        res_sysacct.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(res_sysacct.receipt.antimalware_policy.non_compliant, 0);
    assert_eq!(res_sysacct.receipt.antimalware_policy.undecided, 1);
    assert_eq!(
        res_sysacct.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::StatusUndecided
    );
    assert!(
        res_sysacct.receipt.antimalware_policy.devices[0]
            .reason
            .contains(DEV_WIN_OK)
    );
    let sysacct_checks = rules::results(
        "acme",
        &res_sysacct.receipt,
        &res_sysacct.settings,
        res_sysacct.started_at,
    );
    assert!(
        sysacct_checks
            .antimalware_policy
            .observations()
            .iter()
            .any(|obs| obs.key == format!("unmatched-policy-statuses-{POLICY_WIN_AV}"))
    );
    assert_all_replay("acme", &res_sysacct);

    // 3. Opaque GUID status ID + null/userless UPN -> InsufficientEvidence, never NotAssigned.
    let mut null_upn_dev = managed_device_json(
        DEV_WIN_OK,
        "KIOSK-WIN-01",
        "SN-KIOSK-01",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "",
        Some(recent),
        "company",
    );
    null_upn_dev["userPrincipalName"] = Value::Null;
    let null_upn_opaque = FakeGraph::new()
        .with_managed_devices(vec![null_upn_dev])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![json!({
                "id": "e8e90346-0346-e8e9-4603-e9e84603e9e8",
                "deviceDisplayName": "KIOSK-WIN-01",
                "userPrincipalName": null,
                "status": "compliant",
                "lastReportedDateTime": recent_rfc,
            })],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_null_upn = observe_with_fetch(&null_upn_opaque, TENANT_ID, &settings).await;
    assert_eq!(
        res_null_upn.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(res_null_upn.receipt.antimalware_policy.non_compliant, 0);
    assert_eq!(
        res_null_upn.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::StatusUndecided
    );
    assert_all_replay("acme", &res_null_upn);

    // 4. Opaque GUID status ID + duplicate `(deviceDisplayName, userPrincipalName)` across two
    //    devices -> ambiguous, both devices stay StatusUndecided (InsufficientEvidence), never
    //    NotAssigned / Failed.
    let dup_graph = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                "dev-dup-01",
                "SHARED-PC",
                "SN-DUP-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "alex@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                "dev-dup-02",
                "SHARED-PC",
                "SN-DUP-02",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "alex@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![
                json!({
                    "id": "f1f11111-1111-4111-8111-111111111111",
                    "deviceDisplayName": "SHARED-PC",
                    "userPrincipalName": "alex@northwind.example",
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
                json!({
                    "id": "f2f22222-2222-4222-8222-222222222222",
                    "deviceDisplayName": "SHARED-PC",
                    "userPrincipalName": "alex@northwind.example",
                    "status": "compliant",
                    "lastReportedDateTime": recent_rfc,
                }),
            ],
        )
        .with_protection_state(
            "dev-dup-01",
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            "dev-dup-02",
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_dup = observe_with_fetch(&dup_graph, TENANT_ID, &settings).await;
    assert_eq!(
        res_dup.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(res_dup.receipt.antimalware_policy.non_compliant, 0);
    assert_eq!(res_dup.receipt.antimalware_policy.undecided, 2);
    assert!(
        res_dup
            .receipt
            .antimalware_policy
            .devices
            .iter()
            .all(|device| device.standing == AntimalwareStanding::StatusUndecided)
    );
    assert_all_replay("acme", &res_dup);
}

struct RecordingGraph {
    inner: FakeGraph,
    requested: Arc<Mutex<Vec<String>>>,
}

impl Fetch for RecordingGraph {
    async fn get(&self, url: String) -> Result<Value, GraphError> {
        self.requested.lock().unwrap().push(url.clone());
        self.inner.get(url).await
    }
}

/// Finding 317-2 (part 1): `windowsProtectionState` skips out-of-scope Windows devices
/// (Configuration Manager hybrid agents, `excluded_device_ids`, and owner types outside
/// `included_owner_types`) so errors on those devices never degrade health or break Defender.
#[tokio::test]
async fn windows_protection_state_skips_out_of_scope_windows_devices() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let mut sccm_win = managed_device_json(
        "dev-sccm-win",
        "SCCM-BOX",
        "SN-SCCM",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "sccm@northwind.example",
        Some(recent),
        "company",
    );
    sccm_win["managementAgent"] = json!("configurationManagerClientMdm");

    let inner = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            sccm_win,
            managed_device_json(
                DEV_LAB_EXCLUDED,
                "LAB-BOX-99",
                "SN-LAB-99",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "lab@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                "dev-byod-win",
                "BYOD-WIN",
                "SN-BYOD-WIN",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "byod@northwind.example",
                Some(recent),
                "personal",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        // Out-of-scope Windows devices would return 500/Unavailable if queried.
        .err(
            windows_protection_state_url("dev-sccm-win"),
            GraphError::Unavailable,
        )
        .err(
            windows_protection_state_url(DEV_LAB_EXCLUDED),
            GraphError::Unavailable,
        )
        .err(
            windows_protection_state_url("dev-byod-win"),
            GraphError::Unavailable,
        );

    let requested = Arc::new(Mutex::new(Vec::new()));
    let graph = RecordingGraph {
        inner,
        requested: requested.clone(),
    };
    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;

    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(collected.receipt.inputs.protection_states_error, None);
    assert!(collected.receipt.inputs.protection_state_errors.is_empty());
    assert_eq!(collected.health.state, HealthState::Verified);

    let urls = requested.lock().unwrap().clone();
    assert!(urls.contains(&windows_protection_state_url(DEV_WIN_OK)));
    assert!(!urls.contains(&windows_protection_state_url("dev-sccm-win")));
    assert!(!urls.contains(&windows_protection_state_url(DEV_LAB_EXCLUDED)));
    assert!(!urls.contains(&windows_protection_state_url("dev-byod-win")));
    assert_all_replay("acme", &collected);
}

/// Finding 317-2 (part 2): a per-device `windowsProtectionState` failure on the 2nd+ Windows
/// device records the error for that specific device as `SourceError::Unavailable`
/// (`source_unavailable`), NEVER misclassified as `FailedPage` / `PaginationGap`.
#[tokio::test]
async fn windows_protection_state_per_device_error_on_second_device_is_source_unavailable_not_pagination_gap()
 {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let dev2 = "dev-win-02";
    let graph = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev2,
                "LAPTOP-WIN-02",
                "SN-WIN-02",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "omar@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![
                policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                policy_status_json(
                    dev2,
                    "LAPTOP-WIN-02",
                    "omar@northwind.example",
                    "compliant",
                    Some(recent),
                ),
            ],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .err(windows_protection_state_url(dev2), GraphError::Unavailable);

    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;

    assert_eq!(
        collected.receipt.inputs.protection_states_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(
        collected.receipt.inputs.protection_state_errors.get(dev2),
        Some(&SourceError::Unavailable)
    );
    assert!(
        !collected
            .receipt
            .inputs
            .protection_state_errors
            .contains_key(DEV_WIN_OK)
    );
    assert_eq!(
        collected.receipt.defender_protection_state.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.defender_protection_state.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    let failed_dev = collected
        .receipt
        .defender_protection_state
        .devices
        .iter()
        .find(|device| device.id == dev2)
        .unwrap();
    assert_eq!(
        failed_dev.standing,
        DefenderStanding::ProtectionStateMissing
    );
    assert!(failed_dev.reason.contains("failed"));
    assert!(!failed_dev.reason.contains("third-party"));
    assert_all_replay("acme", &collected);
}

/// Finding 317-2 (part 3): HTTP `204 No Content` decodes to an empty JSON object rather than a
/// parse error, producing `Ok(None)` (`ProtectionStateMissing`) without degrading connector health.
#[test]
fn windows_protection_state_http_204_decodes_to_empty_missing_state() {
    let decoded = decode_graph_response(StatusCode::NO_CONTENT, b"").expect("204 is not an error");
    assert_eq!(decoded, json!({}));
    assert_eq!(
        parse_windows_protection_state(DEV_WIN_OK, &decoded),
        Ok(None)
    );
}

struct SlowProtectionGraph {
    inner: FakeGraph,
    fast_protection_reads: usize,
    delay: std::time::Duration,
    protection_calls: Arc<AtomicUsize>,
    total_calls: Arc<AtomicUsize>,
}

impl Fetch for SlowProtectionGraph {
    async fn get(&self, url: String) -> Result<Value, GraphError> {
        self.total_calls.fetch_add(1, Ordering::SeqCst);
        if url.ends_with("/windowsProtectionState") {
            let call_index = self.protection_calls.fetch_add(1, Ordering::SeqCst);
            if call_index >= self.fast_protection_reads {
                tokio::time::sleep(self.delay).await;
            }
        } else if url.contains("$skiptoken=p2") {
            tokio::time::sleep(self.delay).await;
        }
        self.inner.get(url).await
    }
}

/// Finding 317-3: collection enforces the run `deadline()` across both pagination and per-device
/// `windowsProtectionState` reads, stopping cleanly within budget with `Partial` coverage naming
/// what was not read instead of overrunning the lease.
#[tokio::test]
async fn deadline_cutoff_stops_collection_within_budget_with_partial_coverage_naming_unread() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // Case A: Fleet of 10 in-scope Windows devices where per-device protection reads outrun the
    // deadline. Collection must stop early, avoid reading remaining devices, and record Partial
    // coverage naming the unread devices.
    let mut devices = Vec::new();
    let mut statuses = Vec::new();
    let mut inner = FakeGraph::new()
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json());
    for index in 0..10 {
        let id = format!("dev-win-{index:02}");
        let name = format!("LAPTOP-{index:02}");
        let upn = format!("user{index}@northwind.example");
        devices.push(managed_device_json(
            &id,
            &name,
            &format!("SN-{index:02}"),
            "Windows",
            "10.0.22631.4460",
            Some(true),
            &upn,
            Some(recent),
            "company",
        ));
        statuses.push(policy_status_json(
            &id,
            &name,
            &upn,
            "compliant",
            Some(recent),
        ));
        inner = inner.with_protection_state(
            &id,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    }
    inner = inner
        .with_managed_devices(devices)
        .with_policy_statuses(POLICY_WIN_AV, statuses);

    let protection_calls = Arc::new(AtomicUsize::new(0));
    let total_calls = Arc::new(AtomicUsize::new(0));
    let slow_graph = SlowProtectionGraph {
        inner,
        fast_protection_reads: 2,
        delay: std::time::Duration::from_millis(250),
        protection_calls: protection_calls.clone(),
        total_calls: total_calls.clone(),
    };
    let tight_deadline = Instant::now() + std::time::Duration::from_millis(80);
    let started = Instant::now();
    let collected =
        observe_with_fetch_until(&slow_graph, TENANT_ID, &settings, tight_deadline).await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < std::time::Duration::from_millis(220),
        "run overran deadline budget: {elapsed:?}"
    );
    let calls = protection_calls.load(Ordering::SeqCst);
    assert_eq!(
        calls, 3,
        "expected 2 fast per-device reads plus 1 cut-off read, got {calls}"
    );
    assert_eq!(collected.receipt.inputs.protection_states.len(), 2);
    assert_eq!(collected.receipt.inputs.protection_state_errors.len(), 8);
    assert_eq!(
        collected.receipt.inputs.protection_states_error,
        Some(SourceError::DeadlineExceeded)
    );
    assert!(!collected.receipt.inputs.protection_states.is_empty());
    assert!(!collected.receipt.inputs.protection_state_errors.is_empty());
    assert!(
        collected
            .receipt
            .inputs
            .protection_state_errors
            .values()
            .all(|error| *error == SourceError::DeadlineExceeded)
    );
    assert_eq!(
        collected.receipt.defender_protection_state.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        collected.receipt.defender_protection_state.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::Passed
    );
    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    let unread_id = collected
        .receipt
        .inputs
        .protection_state_errors
        .keys()
        .next()
        .unwrap();
    assert!(
        checks
            .defender_protection_state
            .observations()
            .iter()
            .any(|obs| obs.key == "source-windows-protection-state"
                && obs.detail.contains(unread_id))
    );
    assert_all_replay("acme", &collected);

    // Case B: Deadline expires during page 2 of `managedDevices` pagination -> Partial coverage,
    // no requests sent to compliance policies or windowsProtectionState.
    let page2_url =
        "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=p2";
    let paged_inner = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_OK, "LAPTOP-WIN-01", "SN-01", "Windows", "10.0.22631.4460",
                    Some(true), "priya@northwind.example", Some(recent), "company"
                )],
                "@odata.nextLink": page2_url,
            }),
        )
        .ok(page2_url, json!({ "value": [] }))
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json());
    let page_protection_calls = Arc::new(AtomicUsize::new(0));
    let page_total_calls = Arc::new(AtomicUsize::new(0));
    let slow_paged = SlowProtectionGraph {
        inner: paged_inner,
        fast_protection_reads: 0,
        delay: std::time::Duration::from_millis(250),
        protection_calls: page_protection_calls.clone(),
        total_calls: page_total_calls.clone(),
    };
    let page_deadline = Instant::now() + std::time::Duration::from_millis(80);
    let res_paged =
        observe_with_fetch_until(&slow_paged, TENANT_ID, &settings, page_deadline).await;
    assert_eq!(
        res_paged.receipt.inputs.managed_devices_error,
        Some(SourceError::DeadlineExceeded)
    );
    assert_eq!(
        res_paged.receipt.disk_encryption.coverage,
        CoverageState::Partial
    );
    assert_eq!(
        res_paged.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(page_protection_calls.load(Ordering::SeqCst), 0);
    // Only page 1 and the timed-out page 2 were attempted; compliancePolicies was skipped.
    assert_eq!(page_total_calls.load(Ordering::SeqCst), 2);
    assert_all_replay("acme", &res_paged);
}

/// Finding 317-4: Microsoft-documented non-computer Intune platforms (`Windows Phone`,
/// `WindowsPhone`, `Windows Mobile`, `WindowsRT`, `ChromeOS`, `visionOS`, `tvOS`) are classified
/// as out of scope rather than `PlatformUnknown` or `Platform::Windows`, while blank and truly
/// unrecognized OS strings remain `PlatformUnknown` (`InsufficientEvidence`).
#[tokio::test]
async fn non_computer_os_values_are_out_of_scope_while_blank_or_unrecognized_stay_unknown() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // Unit-level classification verification.
    for os in [
        "Windows Phone",
        "WindowsPhone",
        "Windows Mobile",
        "Windows 10 Mobile",
        "WindowsRT",
        "Windows RT",
        "ChromeOS",
        "visionOS",
        "tvOS",
    ] {
        assert!(
            matches!(classify_graph_os(Some(os)), GraphOs::OtherRecognized(_)),
            "expected OtherRecognized for {os}"
        );
        assert_eq!(Platform::from_graph_os(os), None, "expected None for {os}");
    }
    assert_eq!(classify_graph_os(Some("")), GraphOs::Unknown);
    assert_eq!(classify_graph_os(Some("UnknownFutureOS")), GraphOs::Unknown);
    assert_eq!(
        classify_graph_os(Some("Windows 11")),
        GraphOs::Platform(Platform::Windows)
    );

    // Tenant with one compliant Windows computer plus company-owned non-computer devices:
    // all three Intune checks must PASS and no `windowsProtectionState` call is made for them.
    let mut devices = vec![managed_device_json(
        DEV_WIN_OK,
        "LAPTOP-WIN-01",
        "SN-WIN-01",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    )];
    let non_computer_oses = [
        ("dev-wp-1", "Windows Phone"),
        ("dev-wp-2", "WindowsPhone"),
        ("dev-wm-1", "Windows Mobile"),
        ("dev-wrt-1", "WindowsRT"),
        ("dev-chrome-1", "ChromeOS"),
        ("dev-vision-1", "visionOS"),
        ("dev-tv-1", "tvOS"),
    ];
    let mut inner = FakeGraph::new()
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    for (id, os) in non_computer_oses {
        devices.push(managed_device_json(
            id,
            id,
            id,
            os,
            "1.0",
            Some(false),
            "fleet@northwind.example",
            Some(recent),
            "company",
        ));
        inner = inner.err(windows_protection_state_url(id), GraphError::Unavailable);
    }
    inner = inner.with_managed_devices(devices);

    let collected = observe_with_fetch(&inner, TENANT_ID, &settings).await;
    assert_eq!(collected.receipt.disk_encryption.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.disk_encryption.in_scope, 1);
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::Passed
    );
    assert_eq!(collected.receipt.antimalware_policy.in_scope, 1);
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(collected.receipt.defender_protection_state.in_scope, 1);
    for (id, _) in non_computer_oses {
        assert_eq!(
            collected
                .receipt
                .disk_encryption
                .devices
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .standing,
            DiskEncryptionStanding::OutOfScope
        );
        assert_eq!(
            collected
                .receipt
                .antimalware_policy
                .devices
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .standing,
            AntimalwareStanding::OutOfScope
        );
        assert_eq!(
            collected
                .receipt
                .defender_protection_state
                .devices
                .iter()
                .find(|d| d.id == id)
                .unwrap()
                .standing,
            DefenderStanding::OutOfScope
        );
    }
    assert_all_replay("acme", &collected);

    // Blank or unrecognized OS on a company device stays PlatformUnknown (InsufficientEvidence).
    for unknown_os in ["", "CustomMysteryOS"] {
        let graph_unknown = FakeGraph::new()
            .with_managed_devices(vec![
                managed_device_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "SN-WIN-01",
                    "Windows",
                    "10.0.22631.4460",
                    Some(true),
                    "priya@northwind.example",
                    Some(recent),
                    "company",
                ),
                managed_device_json(
                    "dev-mystery",
                    "MYSTERY-01",
                    "SN-MYS",
                    unknown_os,
                    "1.0",
                    Some(true),
                    "mystery@northwind.example",
                    Some(recent),
                    "company",
                ),
            ])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
            .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_protection_state(
                DEV_WIN_OK,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            );
        let res_unknown = observe_with_fetch(&graph_unknown, TENANT_ID, &settings).await;
        assert_eq!(
            res_unknown.receipt.disk_encryption.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            res_unknown
                .receipt
                .disk_encryption
                .devices
                .iter()
                .find(|d| d.id == "dev-mystery")
                .unwrap()
                .standing,
            DiskEncryptionStanding::PlatformUnknown
        );
        assert_eq!(
            res_unknown.receipt.antimalware_policy.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            res_unknown
                .receipt
                .antimalware_policy
                .devices
                .iter()
                .find(|d| d.id == "dev-mystery")
                .unwrap()
                .standing,
            AntimalwareStanding::PlatformUnknown
        );
        assert_eq!(
            res_unknown.receipt.defender_protection_state.outcome,
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            res_unknown
                .receipt
                .defender_protection_state
                .devices
                .iter()
                .find(|d| d.id == "dev-mystery")
                .unwrap()
                .standing,
            DefenderStanding::PlatformUnknown
        );
        assert_all_replay("acme", &res_unknown);
    }
}

/// Finding 317-11: explicit empty (`test_settings::State::None`) for `included_owner_types` or
/// `included_platforms` reports missing parameters and evaluates devices as `NotDecided` (matching
/// `decided() == false`), never `OutOfScope` or `OwnerTypeUnknown`/`PlatformUnknown`.
#[tokio::test]
async fn explicit_empty_owner_types_and_platforms_report_missing_and_not_decided() {
    let now = Utc::now();
    let graph = passing_graph(now);

    let empty_names = SettingValue::Names { names: Vec::new() };
    let settings = RuleSettings {
        disk_encryption: configured_settings()
            .disk_encryption
            .with(INCLUDED_OWNER_TYPES.key, empty_names.clone())
            .with(INCLUDED_PLATFORMS.key, empty_names.clone()),
        antimalware_policy: configured_settings()
            .antimalware_policy
            .with(INCLUDED_OWNER_TYPES.key, empty_names.clone()),
        defender_protection_state: configured_settings()
            .defender_protection_state
            .with(INCLUDED_OWNER_TYPES.key, empty_names.clone()),
        defender_tamper_protection: configured_settings()
            .defender_tamper_protection
            .with(INCLUDED_OWNER_TYPES.key, empty_names),
    };

    let disk_params = DiskEncryptionParameters::from_settings(&settings.disk_encryption);
    assert!(!disk_params.decided());
    assert!(
        disk_params
            .missing()
            .contains(&"includedOwnerTypes".to_owned())
    );
    assert!(
        disk_params
            .missing()
            .contains(&"includedPlatforms".to_owned())
    );

    let am_params = AntimalwarePolicyParameters::from_settings(&settings.antimalware_policy);
    assert!(!am_params.decided());
    assert!(
        am_params
            .missing()
            .contains(&"includedOwnerTypes".to_owned())
    );

    let def_params =
        DefenderProtectionParameters::from_settings(&settings.defender_protection_state);
    assert!(!def_params.decided());
    assert!(
        def_params
            .missing()
            .contains(&"includedOwnerTypes".to_owned())
    );

    let tamper_params =
        DefenderTamperParameters::from_settings(&settings.defender_tamper_protection);
    assert!(!tamper_params.decided());
    assert!(
        tamper_params
            .missing()
            .contains(&"includedOwnerTypes".to_owned())
    );

    let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;
    assert_eq!(
        collected.receipt.disk_encryption.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected
            .receipt
            .disk_encryption
            .devices
            .iter()
            .find(|d| d.id == DEV_WIN_OK)
            .unwrap()
            .standing,
        DiskEncryptionStanding::NotDecided
    );
    assert_eq!(
        collected.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected
            .receipt
            .antimalware_policy
            .devices
            .iter()
            .find(|d| d.id == DEV_WIN_OK)
            .unwrap()
            .standing,
        AntimalwareStanding::NotDecided
    );
    assert_eq!(
        collected.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected
            .receipt
            .defender_protection_state
            .devices
            .iter()
            .find(|d| d.id == DEV_WIN_OK)
            .unwrap()
            .standing,
        DefenderStanding::NotDecided
    );
    let tamper_empty_owners = collected
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_empty_owners.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_empty_owners
            .devices
            .iter()
            .find(|d| d.id == DEV_WIN_OK)
            .unwrap()
            .standing,
        DefenderStanding::NotDecided
    );

    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    assert!(
        checks
            .disk_encryption
            .observations()
            .iter()
            .any(|obs| obs.key == "parameter-includedOwnerTypes")
    );
    assert!(
        checks
            .disk_encryption
            .observations()
            .iter()
            .any(|obs| obs.key == "parameter-includedPlatforms")
    );
    assert!(
        checks
            .antimalware_policy
            .observations()
            .iter()
            .any(|obs| obs.key == "parameter-includedOwnerTypes")
    );
    assert!(
        checks
            .defender_protection_state
            .observations()
            .iter()
            .any(|obs| obs.key == "parameter-includedOwnerTypes")
    );
    assert!(
        checks
            .defender_tamper_protection
            .observations()
            .iter()
            .any(|obs| obs.key == "parameter-includedOwnerTypes")
    );
    assert!(collected.receipt.coverage_complete());
    for check in checks.all() {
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
                .any(|key| key == EXCLUDED_DEVICE_IDS.key)
        );
    }
    assert_eq!(
        checks.disk_encryption.blocking_settings(),
        [INCLUDED_OWNER_TYPES.key, INCLUDED_PLATFORMS.key]
    );
    assert_eq!(
        checks.antimalware_policy.blocking_settings(),
        [INCLUDED_OWNER_TYPES.key]
    );
    assert_eq!(
        checks.defender_protection_state.blocking_settings(),
        [INCLUDED_OWNER_TYPES.key]
    );
    assert_all_replay("acme", &collected);
}

/// Finding 317-12 & 317-16: initial Graph HTTP `401` sets `Failure::Refused` and
/// `HealthState::Revoked` (matching Entra token refusal and docs), whereas a mid-run Graph `401`
/// after earlier reads succeeded keeps `failure: None` and `HealthState::Degraded`; undecided
/// `complianceStatus` (`remediated`/`unknown`) uses accurate Graph v1.0 enum wording.
#[tokio::test]
async fn graph_401_alignment_and_compliance_status_wording() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // Initial Graph HTTP 401 before any read succeeds -> Failure::Refused, HealthState::Revoked.
    let initial_401 = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Unauthorized)
        .err(compliance_policies_url(), GraphError::Unauthorized);
    let res_initial = observe_with_fetch(&initial_401, TENANT_ID, &settings).await;
    assert_eq!(res_initial.failure, Some(Failure::Refused));
    assert_eq!(res_initial.health.state, HealthState::Revoked);
    assert_eq!(res_initial.health.reason, None);

    // Mid-run Graph HTTP 401 after managedDevices succeeded -> failure None, Degraded.
    let mid_run_401 = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .err(compliance_policies_url(), GraphError::Unauthorized)
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_mid = observe_with_fetch(&mid_run_401, TENANT_ID, &settings).await;
    assert_eq!(res_mid.failure, None);
    assert_eq!(res_mid.health.state, HealthState::Degraded);
    assert_eq!(
        res_mid.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // Undecided `complianceStatus` (`remediated` alongside `compliant`) names valid Graph v1.0
    // `complianceStatus` values (never `inGracePeriod`, which belongs to `managedDevice`).
    let remediated = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![
                policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                json!({
                    "id": format!("{POLICY_WIN_AV}_{DEV_WIN_OK}_user-2"),
                    "deviceDisplayName": "LAPTOP-WIN-01",
                    "userPrincipalName": "priya@northwind.example",
                    "status": "remediated",
                    "lastReportedDateTime": recent.to_rfc3339(),
                }),
            ],
        )
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_rem = observe_with_fetch(&remediated, TENANT_ID, &settings).await;
    assert_eq!(
        res_rem.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        res_rem.receipt.antimalware_policy.devices[0].standing,
        AntimalwareStanding::StatusUndecided
    );
    assert!(
        !res_rem.receipt.antimalware_policy.devices[0]
            .reason
            .contains("inGracePeriod")
    );
    assert!(
        res_rem.receipt.antimalware_policy.devices[0]
            .reason
            .contains("remediated")
    );
    assert_all_replay("acme", &res_rem);
}

/// Finding 317-17: when the per-device `windowsProtectionState` loop stops early on HTTP `429`
/// (`RateLimited`), every remaining in-scope Windows device is recorded in
/// `protection_state_errors` with `RateLimited`, `source-windows-protection-state` reports the
/// true unread count and sample, each unread device's observation names the rate limit rather than
/// claiming Graph returned no protection state, and devices read before the stop keep their
/// results.
#[tokio::test]
async fn windows_protection_state_early_stop_on_429_records_every_unread_device() {
    assert_eq!(
        decode_graph_response(StatusCode::TOO_MANY_REQUESTS, b""),
        Err(GraphError::RateLimited)
    );

    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    let mut devices = Vec::new();
    let mut statuses = Vec::new();
    let mut inner = FakeGraph::new()
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json());

    for index in 1..=8 {
        let id = format!("dev-win-{index:02}");
        let name = format!("LAPTOP-WIN-{index:02}");
        let upn = format!("user{index:02}@northwind.example");
        devices.push(managed_device_json(
            &id,
            &name,
            &format!("SN-WIN-{index:02}"),
            "Windows",
            "10.0.22631.4460",
            Some(true),
            &upn,
            Some(recent),
            "company",
        ));
        statuses.push(policy_status_json(
            &id,
            &name,
            &upn,
            "compliant",
            Some(recent),
        ));
        if index == 3 {
            inner = inner.err(windows_protection_state_url(&id), GraphError::RateLimited);
        } else {
            inner = inner.with_protection_state(
                &id,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            );
        }
    }
    // Include an out-of-scope macOS device to verify it is neither queried nor counted as unread.
    devices.push(managed_device_json(
        DEV_MAC_OK,
        "MACBOOK-01",
        "SN-MAC-01",
        "macOS",
        "14.6.1",
        Some(true),
        "mac@northwind.example",
        Some(recent),
        "company",
    ));
    inner = inner
        .with_managed_devices(devices)
        .with_policy_statuses(POLICY_WIN_AV, statuses);

    let requested = Arc::new(Mutex::new(Vec::new()));
    let graph = RecordingGraph {
        inner,
        requested: requested.clone(),
    };
    let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;

    let urls = requested.lock().unwrap().clone();
    for id in ["dev-win-01", "dev-win-02", "dev-win-03"] {
        assert!(
            urls.contains(&windows_protection_state_url(id)),
            "expected Graph read for {id}"
        );
    }
    for id in [
        "dev-win-04",
        "dev-win-05",
        "dev-win-06",
        "dev-win-07",
        "dev-win-08",
        DEV_MAC_OK,
    ] {
        assert!(
            !urls.contains(&windows_protection_state_url(id)),
            "did not expect Graph read for {id} after 429 stop"
        );
    }

    assert_eq!(
        collected.receipt.inputs.protection_states_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(collected.receipt.inputs.protection_states.len(), 2);
    assert!(
        collected
            .receipt
            .inputs
            .protection_states
            .get("dev-win-01")
            .is_some_and(Option::is_some)
    );
    assert!(
        collected
            .receipt
            .inputs
            .protection_states
            .get("dev-win-02")
            .is_some_and(Option::is_some)
    );
    assert_eq!(collected.receipt.inputs.protection_state_errors.len(), 6);
    for id in [
        "dev-win-03",
        "dev-win-04",
        "dev-win-05",
        "dev-win-06",
        "dev-win-07",
        "dev-win-08",
    ] {
        assert_eq!(
            collected.receipt.inputs.protection_state_errors.get(id),
            Some(&SourceError::RateLimited),
            "expected RateLimited error for unread device {id}"
        );
    }
    assert!(
        !collected
            .receipt
            .inputs
            .protection_state_errors
            .contains_key(DEV_MAC_OK)
    );

    let defender = &collected.receipt.defender_protection_state;
    assert_eq!(defender.outcome, Outcome::InsufficientEvidence);
    assert_eq!(defender.coverage, CoverageState::Partial);
    assert_eq!(defender.coverage_reasons, vec![CoverageReason::RateLimit]);
    assert_eq!(defender.in_scope, 8);
    assert_eq!(defender.protected, 2);
    assert_eq!(defender.unprotected, 0);
    assert_eq!(defender.undecided, 6);
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));

    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    let source_obs = checks
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("source-windows-protection-state observation must be present");
    assert!(
        source_obs.detail.contains("6 device(s) not read"),
        "expected 6 unread devices in source observation, got: {}",
        source_obs.detail
    );
    for id in [
        "dev-win-03",
        "dev-win-04",
        "dev-win-05",
        "dev-win-06",
        "dev-win-07",
    ] {
        assert!(
            source_obs.detail.contains(id),
            "expected sampled unread device {id} in source observation: {}",
            source_obs.detail
        );
    }
    assert!(
        source_obs.detail.contains("and 1 more"),
        "expected overflow suffix for 6th unread device: {}",
        source_obs.detail
    );
    assert!(source_obs.detail.contains("429"));

    for id in ["dev-win-01", "dev-win-02"] {
        let dev = defender
            .devices
            .iter()
            .find(|device| device.id == id)
            .unwrap();
        assert_eq!(dev.standing, DefenderStanding::Protected);
        assert_eq!(dev.outcome, Some(Outcome::Passed));
        assert_eq!(dev.malware_protection_enabled, Some(true));
        let obs = checks
            .defender_protection_state
            .observations()
            .iter()
            .find(|obs| obs.key == format!("device-{id}"))
            .unwrap();
        assert!(obs.detail.contains("malwareProtection=true"));
        assert!(!obs.detail.contains("429"));
    }

    for id in [
        "dev-win-03",
        "dev-win-04",
        "dev-win-05",
        "dev-win-06",
        "dev-win-07",
        "dev-win-08",
    ] {
        let dev = defender
            .devices
            .iter()
            .find(|device| device.id == id)
            .unwrap();
        assert_eq!(dev.standing, DefenderStanding::ProtectionStateMissing);
        assert_eq!(dev.outcome, Some(Outcome::InsufficientEvidence));
        assert!(
            dev.reason.contains("429"),
            "expected 429 in reason for {id}, got: {}",
            dev.reason
        );
        assert!(
            !dev.reason.contains("returned no windowsProtectionState")
                && !dev.reason.contains("204/404")
                && !dev.reason.contains("third-party"),
            "unread device {id} must not claim Graph returned no protection state: {}",
            dev.reason
        );
        let obs = checks
            .defender_protection_state
            .observations()
            .iter()
            .find(|obs| obs.key == format!("device-{id}"))
            .unwrap();
        assert!(
            obs.detail.contains("429"),
            "expected 429 in observation for {id}, got: {}",
            obs.detail
        );
        assert!(
            !obs.detail.contains("returned no windowsProtectionState")
                && !obs.detail.contains("204/404")
                && !obs.detail.contains("third-party"),
            "unread device observation {id} must not claim Graph returned no protection state: {}",
            obs.detail
        );
    }

    assert_all_replay("acme", &collected);
}

/// Finding 317-17: when the per-device `windowsProtectionState` loop stops early on HTTP `403`
/// (`MissingPermission`) or HTTP `401` (`ExpiredCredential`), every remaining in-scope Windows
/// device is recorded in `protection_state_errors` with the stopping error,
/// `source-windows-protection-state` counts and samples every unread device, each unread device's
/// observation reflects that error, and devices read before the stop keep both passing and failing
/// results.
#[tokio::test]
async fn windows_protection_state_early_stop_on_403_and_401_records_every_unread_device() {
    assert_eq!(
        decode_graph_response(StatusCode::FORBIDDEN, b""),
        Err(GraphError::Refused)
    );
    assert_eq!(
        decode_graph_response(StatusCode::UNAUTHORIZED, b""),
        Err(GraphError::Unauthorized)
    );

    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // Case A: 5 in-scope Windows devices; dev-win-01 protected, dev-win-02 failing (real-time
    // protection off), dev-win-03 returns HTTP 403, dev-win-04..05 are skipped and recorded.
    let mut devices_403 = Vec::new();
    let mut statuses_403 = Vec::new();
    let mut inner_403 = FakeGraph::new()
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json());
    for index in 1..=5 {
        let id = format!("dev-win-{index:02}");
        let name = format!("LAPTOP-403-{index:02}");
        let upn = format!("perm{index:02}@northwind.example");
        devices_403.push(managed_device_json(
            &id,
            &name,
            &format!("SN-403-{index:02}"),
            "Windows",
            "10.0.22631.4460",
            Some(true),
            &upn,
            Some(recent),
            "company",
        ));
        statuses_403.push(policy_status_json(
            &id,
            &name,
            &upn,
            "compliant",
            Some(recent),
        ));
        inner_403 = match index {
            1 => inner_403.with_protection_state(
                &id,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            ),
            2 => inner_403.with_protection_state(
                &id,
                protection_state_json(
                    Some(true),
                    Some(false),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            ),
            3 => inner_403.err(windows_protection_state_url(&id), GraphError::Refused),
            _ => inner_403.with_protection_state(
                &id,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            ),
        };
    }
    inner_403 = inner_403
        .with_managed_devices(devices_403)
        .with_policy_statuses(POLICY_WIN_AV, statuses_403);

    let requested_403 = Arc::new(Mutex::new(Vec::new()));
    let graph_403 = RecordingGraph {
        inner: inner_403,
        requested: requested_403.clone(),
    };
    let collected_403 = observe_with_fetch(&graph_403, TENANT_ID, &settings).await;

    let urls_403 = requested_403.lock().unwrap().clone();
    for id in ["dev-win-01", "dev-win-02", "dev-win-03"] {
        assert!(urls_403.contains(&windows_protection_state_url(id)));
    }
    for id in ["dev-win-04", "dev-win-05"] {
        assert!(
            !urls_403.contains(&windows_protection_state_url(id)),
            "did not expect Graph read for {id} after 403 stop"
        );
    }

    assert_eq!(
        collected_403.receipt.inputs.protection_states_error,
        Some(SourceError::MissingPermission)
    );
    assert!(
        collected_403
            .receipt
            .inputs
            .missing_permissions
            .iter()
            .any(|perm| perm == MANAGED_DEVICES_READ)
    );
    assert_eq!(collected_403.receipt.inputs.protection_states.len(), 2);
    assert_eq!(
        collected_403.receipt.inputs.protection_state_errors.len(),
        3
    );
    for id in ["dev-win-03", "dev-win-04", "dev-win-05"] {
        assert_eq!(
            collected_403.receipt.inputs.protection_state_errors.get(id),
            Some(&SourceError::MissingPermission)
        );
    }

    let defender_403 = &collected_403.receipt.defender_protection_state;
    // Confirmed failure read before the stop stays Failed while coverage records MissingPermission.
    assert_eq!(defender_403.outcome, Outcome::Failed);
    assert_eq!(defender_403.coverage, CoverageState::Partial);
    assert_eq!(
        defender_403.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(defender_403.in_scope, 5);
    assert_eq!(defender_403.protected, 1);
    assert_eq!(defender_403.unprotected, 1);
    assert_eq!(defender_403.undecided, 3);
    assert_eq!(collected_403.health.state, HealthState::Degraded);
    assert_eq!(
        collected_403.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    let checks_403 = rules::results(
        "acme",
        &collected_403.receipt,
        &collected_403.settings,
        collected_403.started_at,
    );
    let source_403 = checks_403
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("source-windows-protection-state observation must be present");
    assert!(
        source_403.detail.contains("3 device(s) not read"),
        "expected 3 unread devices in source observation, got: {}",
        source_403.detail
    );
    for id in ["dev-win-03", "dev-win-04", "dev-win-05"] {
        assert!(source_403.detail.contains(id));
    }
    assert!(source_403.detail.contains("403"));
    assert!(source_403.detail.contains(MANAGED_DEVICES_READ));

    let dev1 = defender_403
        .devices
        .iter()
        .find(|device| device.id == "dev-win-01")
        .unwrap();
    assert_eq!(dev1.standing, DefenderStanding::Protected);
    assert_eq!(dev1.outcome, Some(Outcome::Passed));
    let obs1 = checks_403
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "device-dev-win-01")
        .unwrap();
    assert!(obs1.detail.contains("realTimeProtection=true"));

    let dev2 = defender_403
        .devices
        .iter()
        .find(|device| device.id == "dev-win-02")
        .unwrap();
    assert_eq!(dev2.standing, DefenderStanding::ProtectionOff);
    assert_eq!(dev2.outcome, Some(Outcome::Failed));
    let obs2 = checks_403
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "device-dev-win-02")
        .unwrap();
    assert!(obs2.detail.contains("realTimeProtection=false"));

    for id in ["dev-win-03", "dev-win-04", "dev-win-05"] {
        let dev = defender_403
            .devices
            .iter()
            .find(|device| device.id == id)
            .unwrap();
        assert_eq!(dev.standing, DefenderStanding::ProtectionStateMissing);
        assert_eq!(dev.outcome, Some(Outcome::InsufficientEvidence));
        assert!(dev.reason.contains("403") && dev.reason.contains(MANAGED_DEVICES_READ));
        assert!(
            !dev.reason.contains("returned no windowsProtectionState")
                && !dev.reason.contains("204/404")
                && !dev.reason.contains("third-party"),
            "unread device {id} must not claim Graph returned no protection state: {}",
            dev.reason
        );
        let obs = checks_403
            .defender_protection_state
            .observations()
            .iter()
            .find(|obs| obs.key == format!("device-{id}"))
            .unwrap();
        assert!(obs.detail.contains("403") && obs.detail.contains(MANAGED_DEVICES_READ));
        assert!(
            !obs.detail.contains("returned no windowsProtectionState")
                && !obs.detail.contains("204/404")
                && !obs.detail.contains("third-party"),
            "unread device observation {id} must not claim Graph returned no protection state: {}",
            obs.detail
        );
    }
    assert_all_replay("acme", &collected_403);

    // Case B: 4 in-scope Windows devices; dev-win-01 protected, dev-win-02 hits mid-run HTTP 401,
    // dev-win-03..04 are skipped and recorded with ExpiredCredential.
    let mut devices_401 = Vec::new();
    let mut statuses_401 = Vec::new();
    let mut inner_401 = FakeGraph::new()
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json());
    for index in 1..=4 {
        let id = format!("dev-win-{index:02}");
        let name = format!("LAPTOP-401-{index:02}");
        let upn = format!("auth{index:02}@northwind.example");
        devices_401.push(managed_device_json(
            &id,
            &name,
            &format!("SN-401-{index:02}"),
            "Windows",
            "10.0.22631.4460",
            Some(true),
            &upn,
            Some(recent),
            "company",
        ));
        statuses_401.push(policy_status_json(
            &id,
            &name,
            &upn,
            "compliant",
            Some(recent),
        ));
        if index == 2 {
            inner_401 = inner_401.err(windows_protection_state_url(&id), GraphError::Unauthorized);
        } else {
            inner_401 = inner_401.with_protection_state(
                &id,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            );
        }
    }
    inner_401 = inner_401
        .with_managed_devices(devices_401)
        .with_policy_statuses(POLICY_WIN_AV, statuses_401);

    let requested_401 = Arc::new(Mutex::new(Vec::new()));
    let graph_401 = RecordingGraph {
        inner: inner_401,
        requested: requested_401.clone(),
    };
    let collected_401 = observe_with_fetch(&graph_401, TENANT_ID, &settings).await;

    let urls_401 = requested_401.lock().unwrap().clone();
    assert!(urls_401.contains(&windows_protection_state_url("dev-win-01")));
    assert!(urls_401.contains(&windows_protection_state_url("dev-win-02")));
    assert!(!urls_401.contains(&windows_protection_state_url("dev-win-03")));
    assert!(!urls_401.contains(&windows_protection_state_url("dev-win-04")));

    assert_eq!(collected_401.failure, None);
    assert_eq!(collected_401.health.state, HealthState::Degraded);
    assert_eq!(
        collected_401.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        collected_401.receipt.inputs.protection_states_error,
        Some(SourceError::ExpiredCredential)
    );
    assert_eq!(collected_401.receipt.inputs.protection_states.len(), 1);
    assert_eq!(
        collected_401.receipt.inputs.protection_state_errors.len(),
        3
    );
    for id in ["dev-win-02", "dev-win-03", "dev-win-04"] {
        assert_eq!(
            collected_401.receipt.inputs.protection_state_errors.get(id),
            Some(&SourceError::ExpiredCredential)
        );
    }

    let checks_401 = rules::results(
        "acme",
        &collected_401.receipt,
        &collected_401.settings,
        collected_401.started_at,
    );
    let source_401 = checks_401
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("source-windows-protection-state observation must be present");
    assert!(source_401.detail.contains("3 device(s) not read"));
    for id in ["dev-win-02", "dev-win-03", "dev-win-04"] {
        assert!(source_401.detail.contains(id));
    }
    assert!(source_401.detail.contains("401"));

    let dev1_401 = collected_401
        .receipt
        .defender_protection_state
        .devices
        .iter()
        .find(|device| device.id == "dev-win-01")
        .unwrap();
    assert_eq!(dev1_401.standing, DefenderStanding::Protected);
    assert_eq!(dev1_401.outcome, Some(Outcome::Passed));

    for id in ["dev-win-02", "dev-win-03", "dev-win-04"] {
        let dev = collected_401
            .receipt
            .defender_protection_state
            .devices
            .iter()
            .find(|device| device.id == id)
            .unwrap();
        assert_eq!(dev.standing, DefenderStanding::ProtectionStateMissing);
        assert_eq!(dev.outcome, Some(Outcome::InsufficientEvidence));
        assert!(dev.reason.contains("401"));
        assert!(
            !dev.reason.contains("returned no windowsProtectionState")
                && !dev.reason.contains("204/404")
                && !dev.reason.contains("third-party")
        );
        let obs = checks_401
            .defender_protection_state
            .observations()
            .iter()
            .find(|obs| obs.key == format!("device-{id}"))
            .unwrap();
        assert!(obs.detail.contains("401"));
        assert!(
            !obs.detail.contains("returned no windowsProtectionState")
                && !obs.detail.contains("204/404")
                && !obs.detail.contains("third-party")
        );
    }
    assert_all_replay("acme", &collected_401);
}

#[tokio::test]
async fn device_roster_maps_managed_devices_entra_ids_and_fails_closed() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);
    let aad_win = "aaaaaaaa-1111-4111-8111-111111111111";
    let mut win = managed_device_json(
        "dev-win-1",
        "WIN-LAPTOP-01.corp.example",
        "SN-WIN-100",
        "Windows",
        "10.0.22631",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    win["azureADDeviceId"] = json!(aad_win);

    // Nil GUID must be normalized to None so unjoined devices do not collide on nil GUID.
    let mut mac = managed_device_json(
        "dev-mac-2",
        "macbook-02.corp.example",
        "SN-MAC-200",
        "macOS",
        "15.2",
        Some(true),
        "omar@northwind.example",
        Some(recent),
        "company",
    );
    mac["azureADDeviceId"] = json!("00000000-0000-0000-0000-000000000000");

    // Non-computer mobile/ChromeOS stay tagged as non-computers; recognized legacy/wearable OS,
    // personal BYOD devices, and hybrid ConfigMgr agents are left out of the roster.
    let ios = managed_device_json(
        "dev-ios-3",
        "iPhone-03",
        "SN-IOS-300",
        "iOS",
        "18.1",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    let chrome = managed_device_json(
        "dev-chrome-4",
        "ChromeBook-04",
        "SN-CHR-400",
        "ChromeOS",
        "130",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    let tv = managed_device_json(
        "dev-tv-5",
        "AppleTV-05",
        "SN-TV-500",
        "tvOS",
        "18",
        Some(true),
        "ops@northwind.example",
        Some(recent),
        "company",
    );
    let personal = managed_device_json(
        "dev-byod-6",
        "BYOD-06",
        "SN-BYOD-600",
        "",
        "",
        None,
        "byod@northwind.example",
        Some(recent),
        "personal",
    );
    let mut sccm = managed_device_json(
        "dev-sccm-7",
        "SCCM-07",
        "SN-SCCM-700",
        "Windows",
        "10.0.19045",
        Some(true),
        "ops@northwind.example",
        Some(recent),
        "company",
    );
    sccm["managementAgent"] = json!("configurationManagerClient");

    let graph = FakeGraph::new()
        .with_managed_devices(vec![win, mac, ios, chrome, tv, personal, sccm])
        .with_compliance_policies(vec![]);
    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;
    let roster = rules::device_roster(&collected.receipt.inputs);
    assert!(roster.complete);
    let ids: Vec<&str> = roster.devices.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["dev-chrome-4", "dev-ios-3", "dev-mac-2", "dev-win-1"]);

    let win_dev = roster.devices.iter().find(|d| d.id == "dev-win-1").unwrap();
    assert_eq!(win_dev.serial_number.as_deref(), Some("SN-WIN-100"));
    assert_eq!(
        win_dev.hostname.as_deref(),
        Some("WIN-LAPTOP-01.corp.example")
    );
    assert_eq!(win_dev.entra_device_id.as_deref(), Some(aad_win));
    assert_eq!(
        win_dev.platform,
        open_compliance_connectors::device_roster::Platform::Windows
    );

    let mac_dev = roster.devices.iter().find(|d| d.id == "dev-mac-2").unwrap();
    assert_eq!(mac_dev.entra_device_id, None);
    assert_eq!(
        mac_dev.platform,
        open_compliance_connectors::device_roster::Platform::Macos
    );

    // Listing error -> fail closed (complete = false, devices = []).
    let failed_graph = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Refused)
        .with_compliance_policies(vec![]);
    let failed = observe_with_fetch(&failed_graph, TENANT_ID, &configured_settings()).await;
    let failed_roster = rules::device_roster(&failed.receipt.inputs);
    assert!(!failed_roster.complete);
    assert!(failed_roster.devices.is_empty());

    // Missing/unrecognized managedDeviceOwnerType -> fail closed (complete = false, devices = []).
    let missing_owner = managed_device_json(
        "dev-bad-owner",
        "BAD-OWNER-01",
        "SN-BAD-1",
        "Windows",
        "10.0.22631",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "",
    );
    let bad_owner_graph = FakeGraph::new()
        .with_managed_devices(vec![missing_owner])
        .with_compliance_policies(vec![]);
    let bad_owner = observe_with_fetch(&bad_owner_graph, TENANT_ID, &configured_settings()).await;
    let bad_owner_roster = rules::device_roster(&bad_owner.receipt.inputs);
    assert!(!bad_owner_roster.complete);
    assert!(bad_owner_roster.devices.is_empty());
}

#[tokio::test]
async fn antimalware_policy_rejects_non_windows_and_non_antimalware_policies() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // Unit-level checks on policy @odata.type and setting-name classification.
    assert!(is_windows10_compliance_policy(Some(
        "#microsoft.graph.windows10CompliancePolicy"
    )));
    assert!(!is_windows10_compliance_policy(Some(
        "#microsoft.graph.macOSCompliancePolicy"
    )));
    assert!(!is_windows10_compliance_policy(None));
    for valid in [
        "Windows10CompliancePolicy.DefenderEnabled",
        "DefenderEnabled",
        "Windows10CompliancePolicy.RtpEnabled",
        "Windows10CompliancePolicy.SignatureOutOfDate",
        "Windows10CompliancePolicy.AntivirusRequired",
        "Require Microsoft Defender Antimalware",
        "Require real-time protection",
        "Require Microsoft Defender Antimalware security intelligence up-to-date",
        "Require Antivirus",
        "Antivirus",
    ] {
        assert!(
            is_antimalware_setting_name(Some(valid)),
            "expected active anti-malware setting for {valid}"
        );
    }
    for rejected in [
        "",
        "Windows10CompliancePolicy.DefenderVersion",
        "Windows10CompliancePolicy.AntiSpywareRequired",
        "Windows10CompliancePolicy.EarlyLaunchAntiMalwareDriverEnabled",
        "Windows10CompliancePolicy.BitLockerEnabled",
        "Windows10CompliancePolicy.PasswordRequired",
        "Windows10CompliancePolicy.FirewallRequired",
        "Windows10CompliancePolicy.StorageRequireEncryption",
    ] {
        assert!(
            !is_antimalware_setting_name(Some(rejected)),
            "did not expect anti-malware match for {rejected}"
        );
    }

    let make_win_device = || {
        managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )
    };
    let make_protection = || {
        protection_state_json(
            Some(true),
            Some(true),
            Some(true),
            Some(false),
            Some(recent),
        )
    };

    // (a) Non-Windows policy (@odata.type macOS) with compliant AND nonCompliant rows stays
    // InsufficientEvidence (never Passed and never bogus Failed), both live and on @2 replay.
    for status in ["compliant", "nonCompliant"] {
        let mac_policy = FakeGraph::new()
            .with_managed_devices(vec![make_win_device()])
            .with_compliance_policies(vec![json!({
                "id": POLICY_WIN_AV,
                "displayName": "macOS Policy",
                "@odata.type": "#microsoft.graph.macOSCompliancePolicy",
            })])
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    status,
                    Some(recent),
                )],
            )
            .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
            .with_protection_state(DEV_WIN_OK, make_protection());
        let collected = observe_with_fetch(&mac_policy, TENANT_ID, &settings).await;
        assert_eq!(
            collected.receipt.antimalware_policy.outcome,
            Outcome::InsufficientEvidence,
            "non-Windows policy with status={status} must be InsufficientEvidence"
        );
        assert_eq!(collected.receipt.antimalware_policy.non_compliant, 0);
        let checks = rules::results(
            "acme",
            &collected.receipt,
            &collected.settings,
            collected.started_at,
        );
        assert!(
            checks
                .antimalware_policy
                .observations()
                .iter()
                .any(|obs| obs.key == format!("policy-not-windows-{POLICY_WIN_AV}"))
        );
        assert_all_replay("acme", &collected);
    }

    // (b) Windows policy with only non-antimalware settings or empty summaries ->
    // InsufficientEvidence (never Passed), both live and on @2 replay.
    for summaries in [
        vec![],
        vec![json!({ "id": "s1", "settingName": "Windows10CompliancePolicy.BitLockerEnabled" })],
        vec![
            json!({ "id": "s2", "settingName": "Windows10CompliancePolicy.EarlyLaunchAntiMalwareDriverEnabled" }),
        ],
        vec![json!({ "id": "s3", "settingName": "Windows10CompliancePolicy.DefenderVersion" })],
        vec![json!({ "id": "s4", "settingName": "Windows10CompliancePolicy.AntiSpywareRequired" })],
    ] {
        let graph = FakeGraph::new()
            .with_managed_devices(vec![make_win_device()])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win Policy")])
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_policy_summaries(POLICY_WIN_AV, summaries)
            .with_protection_state(DEV_WIN_OK, make_protection());
        let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;
        assert_eq!(
            collected.receipt.antimalware_policy.outcome,
            Outcome::InsufficientEvidence
        );
        let checks = rules::results(
            "acme",
            &collected.receipt,
            &collected.settings,
            collected.started_at,
        );
        assert!(
            checks.antimalware_policy.observations().iter().any(
                |obs| obs.key == format!("policy-missing-antimalware-settings-{POLICY_WIN_AV}")
            )
        );
        assert_all_replay("acme", &collected);
    }

    // (b2) Windows policy whose matched anti-malware summaries have zero evaluated devices
    // (only notApplicable, only unknown, or all zeros — even alongside a compliant non-antimalware
    // setting like PasswordRequired) stays InsufficientEvidence (never Passed and never bogus
    // Failed), keeps verified anti-malware settings as "none" in result(), and agrees on @2 replay.
    for (case_name, summaries) in [
        (
            "notApplicable-only",
            vec![
                json!({
                    "id": "s-pw",
                    "settingName": "Windows10CompliancePolicy.PasswordRequired",
                    "compliantDeviceCount": 1,
                    "nonCompliantDeviceCount": 0,
                    "errorDeviceCount": 0,
                    "conflictDeviceCount": 0,
                    "unknownDeviceCount": 0,
                    "notApplicableDeviceCount": 0,
                }),
                json!({
                    "id": "s-def-na",
                    "settingName": "Windows10CompliancePolicy.DefenderEnabled",
                    "compliantDeviceCount": 0,
                    "nonCompliantDeviceCount": 0,
                    "errorDeviceCount": 0,
                    "conflictDeviceCount": 0,
                    "unknownDeviceCount": 0,
                    "notApplicableDeviceCount": 2,
                }),
            ],
        ),
        (
            "unknown-only",
            vec![json!({
                "id": "s-rtp-unk",
                "settingName": "Windows10CompliancePolicy.RtpEnabled",
                "compliantDeviceCount": 0,
                "nonCompliantDeviceCount": 0,
                "errorDeviceCount": 0,
                "conflictDeviceCount": 0,
                "unknownDeviceCount": 3,
                "notApplicableDeviceCount": 0,
            })],
        ),
        (
            "all-zero",
            vec![json!({
                "id": "s-av-zero",
                "settingName": "Windows10CompliancePolicy.AntivirusRequired",
                "compliantDeviceCount": 0,
                "nonCompliantDeviceCount": 0,
                "errorDeviceCount": 0,
                "conflictDeviceCount": 0,
                "unknownDeviceCount": 0,
                "notApplicableDeviceCount": 0,
            })],
        ),
    ] {
        for status in ["compliant", "nonCompliant"] {
            let graph = FakeGraph::new()
                .with_managed_devices(vec![make_win_device()])
                .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win Policy")])
                .with_policy_statuses(
                    POLICY_WIN_AV,
                    vec![policy_status_json(
                        DEV_WIN_OK,
                        "LAPTOP-WIN-01",
                        "priya@northwind.example",
                        status,
                        Some(recent),
                    )],
                )
                .with_policy_summaries(POLICY_WIN_AV, summaries.clone())
                .with_protection_state(DEV_WIN_OK, make_protection());
            let collected = observe_with_fetch(&graph, TENANT_ID, &settings).await;
            assert_eq!(
                collected.receipt.antimalware_policy.outcome,
                Outcome::InsufficientEvidence,
                "{case_name} with status={status} must be InsufficientEvidence"
            );
            assert_eq!(collected.receipt.antimalware_policy.non_compliant, 0);
            let checks = rules::results(
                "acme",
                &collected.receipt,
                &collected.settings,
                collected.started_at,
            );
            assert!(
                checks
                    .antimalware_policy
                    .observations()
                    .iter()
                    .any(|obs| obs.key
                        == format!("policy-missing-antimalware-settings-{POLICY_WIN_AV}")),
                "{case_name} must emit missing verified anti-malware settings observation"
            );
            let policy_obs = checks
                .antimalware_policy
                .observations()
                .iter()
                .find(|obs| obs.key == format!("policy-{POLICY_WIN_AV}"))
                .expect("selected policy observation");
            let policy_detail = &policy_obs.detail;
            assert!(
                policy_detail.contains("verified anti-malware settings: none"),
                "{case_name} policy observation must align with partition: {policy_detail}"
            );
            assert_all_replay("acme", &collected);
        }
    }

    // (b3) Windows policy whose matched anti-malware summaries have zero compliant devices but
    // non-zero failing counts (nonCompliant / error / conflict): Failed stays Failed when an
    // in-scope device fails, and compliant deviceStatuses cannot yield Passed (InsufficientEvidence).
    for (count_field, failing_status) in [
        ("nonCompliantDeviceCount", "nonCompliant"),
        ("errorDeviceCount", "error"),
        ("conflictDeviceCount", "conflict"),
    ] {
        let failing_summaries = vec![json!({
            "id": format!("s-{count_field}"),
            "settingName": "Windows10CompliancePolicy.DefenderEnabled",
            "compliantDeviceCount": 0,
            count_field: 1,
        })];

        let fail_graph = FakeGraph::new()
            .with_managed_devices(vec![make_win_device()])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win Policy")])
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    failing_status,
                    Some(recent),
                )],
            )
            .with_policy_summaries(POLICY_WIN_AV, failing_summaries.clone())
            .with_protection_state(DEV_WIN_OK, make_protection());
        let collected_fail = observe_with_fetch(&fail_graph, TENANT_ID, &settings).await;
        assert_eq!(
            collected_fail.receipt.antimalware_policy.outcome,
            Outcome::Failed,
            "{count_field}=1 with device status={failing_status} must stay Failed"
        );
        assert_all_replay("acme", &collected_fail);

        let compliant_status_graph = FakeGraph::new()
            .with_managed_devices(vec![make_win_device()])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win Policy")])
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_policy_summaries(POLICY_WIN_AV, failing_summaries)
            .with_protection_state(DEV_WIN_OK, make_protection());
        let collected_ie = observe_with_fetch(&compliant_status_graph, TENANT_ID, &settings).await;
        assert_eq!(
            collected_ie.receipt.antimalware_policy.outcome,
            Outcome::InsufficientEvidence,
            "{count_field}=1 with compliantDeviceCount=0 must never yield Passed"
        );
        assert_eq!(collected_ie.receipt.antimalware_policy.compliant, 0);
        assert_eq!(collected_ie.receipt.antimalware_policy.undecided, 1);
        let checks = rules::results(
            "acme",
            &collected_ie.receipt,
            &collected_ie.settings,
            collected_ie.started_at,
        );
        let key = format!("policy-zero-compliant-antimalware-settings-{POLICY_WIN_AV}");
        assert!(
            checks
                .antimalware_policy
                .observations()
                .iter()
                .any(|obs| obs.key == key)
        );
        assert_all_replay("acme", &collected_ie);
    }

    // (b4) Multi-policy per-policy zero-compliant guard (350-4): a FailingOnlyEvaluated policy
    // only disqualifies its own `compliant` rows, never poisoning devices already proven compliant
    // by a CompliantEvaluated policy or corrupting counts under Failed, while keeping a device
    // whose only `compliant` row comes from the FailingOnlyEvaluated policy undecided (live and @2
    // replay).
    let policy_corp = "pol-win-av-corp";
    let policy_lab = "pol-win-av-lab";
    let corp_summaries = vec![json!({
        "id": "s-corp-def",
        "settingName": "Windows10CompliancePolicy.DefenderEnabled",
        "compliantDeviceCount": 2,
        "nonCompliantDeviceCount": 0,
    })];
    let lab_failing_summaries = vec![json!({
        "id": "s-lab-def",
        "settingName": "Windows10CompliancePolicy.DefenderEnabled",
        "compliantDeviceCount": 0,
        "nonCompliantDeviceCount": 1,
    })];
    let make_multi_settings = |excluded: &[&str]| {
        let mut s = configured_settings();
        let mut am = Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
            .with(
                SELECTED_COMPLIANCE_POLICY_IDS.key,
                SettingValue::Names {
                    names: vec![policy_corp.to_owned(), policy_lab.to_owned()],
                },
            )
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: vec!["company".to_owned()],
                },
            );
        if !excluded.is_empty() {
            am = am.with(
                EXCLUDED_DEVICE_IDS.key,
                SettingValue::Names {
                    names: excluded.iter().map(|id| (*id).to_owned()).collect(),
                },
            );
        }
        s.antimalware_policy = am;
        s
    };
    let make_win = |id: &str, name: &str, serial: &str, upn: &str, owner: &str| {
        managed_device_json(
            id,
            name,
            serial,
            "Windows",
            "10.0.22631.4460",
            Some(true),
            upn,
            Some(recent),
            owner,
        )
    };
    let standing_of = |assessment: &super::rules::AntimalwarePolicyAssessment, id: &str| {
        assessment
            .devices
            .iter()
            .find(|device| device.id == id)
            .map(|device| device.standing)
            .unwrap_or_else(|| panic!("device {id} missing from assessment"))
    };

    // Scenario 1a: FailingOnlyEvaluated policy only targets an out-of-scope Personal device;
    // in-scope Company laptops compliant on policy_corp (no row or notApplicable on policy_lab)
    // must Pass live and on @2 replay, and replaying with Company+Personal must Fail.
    let multi_settings = make_multi_settings(&[]);
    let multi_pass_owner_graph = FakeGraph::new()
        .with_managed_devices(vec![
            make_win(
                "dev-corp-1",
                "CORP-WIN-01",
                "SN-CORP-01",
                "alice@northwind.example",
                "company",
            ),
            make_win(
                "dev-corp-2",
                "CORP-WIN-02",
                "SN-CORP-02",
                "bob@northwind.example",
                "company",
            ),
            make_win(
                "dev-lab-1",
                "LAB-WIN-01",
                "SN-LAB-01",
                "lab@northwind.example",
                "personal",
            ),
        ])
        .with_compliance_policies(vec![
            compliance_policy_json(policy_corp, "Corporate Windows AV"),
            compliance_policy_json(policy_lab, "Lab Windows AV"),
        ])
        .with_policy_statuses(
            policy_corp,
            vec![
                policy_status_json(
                    "dev-corp-1",
                    "CORP-WIN-01",
                    "alice@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                policy_status_json(
                    "dev-corp-2",
                    "CORP-WIN-02",
                    "bob@northwind.example",
                    "compliant",
                    Some(recent),
                ),
            ],
        )
        .with_policy_statuses(
            policy_lab,
            vec![
                policy_status_json(
                    "dev-corp-2",
                    "CORP-WIN-02",
                    "bob@northwind.example",
                    "notApplicable",
                    Some(recent),
                ),
                policy_status_json(
                    "dev-lab-1",
                    "LAB-WIN-01",
                    "lab@northwind.example",
                    "nonCompliant",
                    Some(recent),
                ),
            ],
        )
        .with_policy_summaries(policy_corp, corp_summaries.clone())
        .with_policy_summaries(policy_lab, lab_failing_summaries.clone())
        .with_protection_state("dev-corp-1", make_protection())
        .with_protection_state("dev-corp-2", make_protection())
        .with_protection_state("dev-lab-1", make_protection());
    let collected_s1_owner =
        observe_with_fetch(&multi_pass_owner_graph, TENANT_ID, &multi_settings).await;
    let s1_owner = &collected_s1_owner.receipt.antimalware_policy;
    assert_eq!(
        s1_owner.outcome,
        Outcome::Passed,
        "failing-only policy targeting out-of-scope personal device must not block corporate Passed"
    );
    assert_eq!(s1_owner.in_scope, 2);
    assert_eq!(s1_owner.compliant, 2);
    assert_eq!(s1_owner.non_compliant, 0);
    assert_eq!(s1_owner.undecided, 0);
    assert_eq!(
        standing_of(s1_owner, "dev-corp-1"),
        AntimalwareStanding::Compliant
    );
    assert_eq!(
        standing_of(s1_owner, "dev-corp-2"),
        AntimalwareStanding::Compliant
    );
    assert_eq!(
        standing_of(s1_owner, "dev-lab-1"),
        AntimalwareStanding::OutOfScope
    );
    assert_all_replay("acme", &collected_s1_owner);

    let s1_checks = rules::results(
        "acme",
        &collected_s1_owner.receipt,
        &collected_s1_owner.settings,
        collected_s1_owner.started_at,
    );
    let s1_judged = serde_json::to_value(&s1_checks.antimalware_policy)
        .unwrap()
        .get("judged")
        .cloned()
        .expect("antimalware check carries @2 judged payload");
    assert_eq!(
        s1_judged["unverifiedPolicyIds"],
        json!([]),
        "failing-only policy must not be folded into unverifiedPolicyIds"
    );
    let am_judge_v2_replay = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == ANTIMALWARE_POLICY.id
                && judge.rule_version == ANTIMALWARE_POLICY.version
        })
        .unwrap();
    let both_owners_settings = multi_settings.antimalware_policy.clone().with(
        INCLUDED_OWNER_TYPES.key,
        SettingValue::Names {
            names: vec!["company".to_owned(), "personal".to_owned()],
        },
    );
    assert_eq!(
        (am_judge_v2_replay.judge)(&portable::Judged {
            settings: both_owners_settings,
            judged: &s1_judged,
            finished_at: collected_s1_owner.receipt.inputs.observed_at,
        }),
        Some(ContractOutcome::Failed),
        "@2 replay with personal devices in scope must reflect the failing lab device"
    );

    // Scenario 1b: FailingOnlyEvaluated policy only targets an excluded Company device -> Passed
    // live and on @2 replay.
    let multi_excl_settings = make_multi_settings(&[DEV_LAB_EXCLUDED]);
    let multi_pass_excl_graph = FakeGraph::new()
        .with_managed_devices(vec![
            make_win(
                "dev-corp-1",
                "CORP-WIN-01",
                "SN-CORP-01",
                "alice@northwind.example",
                "company",
            ),
            make_win(
                DEV_LAB_EXCLUDED,
                "LAB-WIN-99",
                "SN-LAB-99",
                "lab@northwind.example",
                "company",
            ),
        ])
        .with_compliance_policies(vec![
            compliance_policy_json(policy_corp, "Corporate Windows AV"),
            compliance_policy_json(policy_lab, "Lab Windows AV"),
        ])
        .with_policy_statuses(
            policy_corp,
            vec![policy_status_json(
                "dev-corp-1",
                "CORP-WIN-01",
                "alice@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_policy_statuses(
            policy_lab,
            vec![
                policy_status_json(
                    "dev-corp-1",
                    "CORP-WIN-01",
                    "alice@northwind.example",
                    "notApplicable",
                    Some(recent),
                ),
                policy_status_json(
                    DEV_LAB_EXCLUDED,
                    "LAB-WIN-99",
                    "lab@northwind.example",
                    "nonCompliant",
                    Some(recent),
                ),
            ],
        )
        .with_policy_summaries(policy_corp, corp_summaries.clone())
        .with_policy_summaries(policy_lab, lab_failing_summaries.clone())
        .with_protection_state("dev-corp-1", make_protection())
        .with_protection_state(DEV_LAB_EXCLUDED, make_protection());
    let collected_s1_excl =
        observe_with_fetch(&multi_pass_excl_graph, TENANT_ID, &multi_excl_settings).await;
    let s1_excl = &collected_s1_excl.receipt.antimalware_policy;
    assert_eq!(
        s1_excl.outcome,
        Outcome::Passed,
        "failing-only policy targeting excluded device must not block Passed"
    );
    assert_eq!(s1_excl.in_scope, 1);
    assert_eq!(s1_excl.compliant, 1);
    assert_eq!(s1_excl.non_compliant, 0);
    assert_eq!(s1_excl.undecided, 0);
    assert_all_replay("acme", &collected_s1_excl);

    // Scenario 2: FailingOnlyEvaluated policy targets an in-scope Company failing device; outcome
    // is Failed and devices compliant on policy_corp remain Compliant (undecided == 0).
    let multi_fail_graph = FakeGraph::new()
        .with_managed_devices(vec![
            make_win(
                "dev-corp-1",
                "CORP-WIN-01",
                "SN-CORP-01",
                "alice@northwind.example",
                "company",
            ),
            make_win(
                "dev-corp-2",
                "CORP-WIN-02",
                "SN-CORP-02",
                "bob@northwind.example",
                "company",
            ),
            make_win(
                "dev-lab-1",
                "LAB-WIN-01",
                "SN-LAB-01",
                "lab@northwind.example",
                "company",
            ),
        ])
        .with_compliance_policies(vec![
            compliance_policy_json(policy_corp, "Corporate Windows AV"),
            compliance_policy_json(policy_lab, "Lab Windows AV"),
        ])
        .with_policy_statuses(
            policy_corp,
            vec![
                policy_status_json(
                    "dev-corp-1",
                    "CORP-WIN-01",
                    "alice@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                policy_status_json(
                    "dev-corp-2",
                    "CORP-WIN-02",
                    "bob@northwind.example",
                    "compliant",
                    Some(recent),
                ),
            ],
        )
        .with_policy_statuses(
            policy_lab,
            vec![
                policy_status_json(
                    "dev-corp-2",
                    "CORP-WIN-02",
                    "bob@northwind.example",
                    "notApplicable",
                    Some(recent),
                ),
                policy_status_json(
                    "dev-lab-1",
                    "LAB-WIN-01",
                    "lab@northwind.example",
                    "nonCompliant",
                    Some(recent),
                ),
            ],
        )
        .with_policy_summaries(policy_corp, corp_summaries.clone())
        .with_policy_summaries(policy_lab, lab_failing_summaries.clone())
        .with_protection_state("dev-corp-1", make_protection())
        .with_protection_state("dev-corp-2", make_protection())
        .with_protection_state("dev-lab-1", make_protection());
    let collected_s2 = observe_with_fetch(&multi_fail_graph, TENANT_ID, &multi_settings).await;
    let s2 = &collected_s2.receipt.antimalware_policy;
    assert_eq!(s2.outcome, Outcome::Failed);
    assert_eq!(s2.in_scope, 3);
    assert_eq!(
        s2.compliant, 2,
        "compliant devices on policy_corp must stay counted as compliant under Failed"
    );
    assert_eq!(s2.non_compliant, 1);
    assert_eq!(
        s2.undecided, 0,
        "failing-only policy must not flip compliant devices on policy_corp to undecided"
    );
    assert_eq!(
        standing_of(s2, "dev-corp-1"),
        AntimalwareStanding::Compliant
    );
    assert_eq!(
        standing_of(s2, "dev-corp-2"),
        AntimalwareStanding::Compliant
    );
    assert_eq!(
        standing_of(s2, "dev-lab-1"),
        AntimalwareStanding::NonCompliant
    );
    assert_all_replay("acme", &collected_s2);

    // Scenario 3: Device whose only `compliant` row comes from the FailingOnlyEvaluated policy
    // remains StatusUndecided -> InsufficientEvidence live and on @2 replay, while a device
    // compliant on policy_corp stays Compliant.
    let multi_zero_graph = FakeGraph::new()
        .with_managed_devices(vec![
            make_win(
                "dev-corp-1",
                "CORP-WIN-01",
                "SN-CORP-01",
                "alice@northwind.example",
                "company",
            ),
            make_win(
                "dev-lab-only",
                "LAB-WIN-02",
                "SN-LAB-02",
                "lab2@northwind.example",
                "company",
            ),
        ])
        .with_compliance_policies(vec![
            compliance_policy_json(policy_corp, "Corporate Windows AV"),
            compliance_policy_json(policy_lab, "Lab Windows AV"),
        ])
        .with_policy_statuses(
            policy_corp,
            vec![
                policy_status_json(
                    "dev-corp-1",
                    "CORP-WIN-01",
                    "alice@northwind.example",
                    "compliant",
                    Some(recent),
                ),
                policy_status_json(
                    "dev-lab-only",
                    "LAB-WIN-02",
                    "lab2@northwind.example",
                    "notApplicable",
                    Some(recent),
                ),
            ],
        )
        .with_policy_statuses(
            policy_lab,
            vec![policy_status_json(
                "dev-lab-only",
                "LAB-WIN-02",
                "lab2@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_policy_summaries(policy_corp, corp_summaries)
        .with_policy_summaries(policy_lab, lab_failing_summaries)
        .with_protection_state("dev-corp-1", make_protection())
        .with_protection_state("dev-lab-only", make_protection());
    let collected_s3 = observe_with_fetch(&multi_zero_graph, TENANT_ID, &multi_settings).await;
    let s3 = &collected_s3.receipt.antimalware_policy;
    assert_eq!(
        s3.outcome,
        Outcome::InsufficientEvidence,
        "device whose only compliant row is on failing-only policy must yield InsufficientEvidence"
    );
    assert_eq!(s3.in_scope, 2);
    assert_eq!(s3.compliant, 1);
    assert_eq!(s3.non_compliant, 0);
    assert_eq!(s3.undecided, 1);
    assert_eq!(
        standing_of(s3, "dev-corp-1"),
        AntimalwareStanding::Compliant
    );
    assert_eq!(
        standing_of(s3, "dev-lab-only"),
        AntimalwareStanding::StatusUndecided
    );
    assert_all_replay("acme", &collected_s3);

    // (c) Windows policy whose deviceSettingStateSummaries call failed (Unavailable) with a
    // nonCompliant row must return InsufficientEvidence (never false Failed), live and on replay.
    let summary_err_graph = FakeGraph::new()
        .with_managed_devices(vec![make_win_device()])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win Policy")])
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "nonCompliant",
                Some(recent),
            )],
        )
        .err(
            policy_setting_summaries_url(POLICY_WIN_AV),
            GraphError::Unavailable,
        )
        .with_protection_state(DEV_WIN_OK, make_protection());
    let res_err = observe_with_fetch(&summary_err_graph, TENANT_ID, &settings).await;
    assert_eq!(
        res_err.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(res_err.receipt.antimalware_policy.non_compliant, 0);
    assert_all_replay("acme", &res_err);

    // (d) Windows policy with verified active anti-malware/antivirus setting summaries passes.
    for setting_name in [
        "Windows10CompliancePolicy.DefenderEnabled",
        "Require Microsoft Defender Antimalware",
        "AntivirusRequired",
        "Require real-time protection",
    ] {
        let pass_graph = FakeGraph::new()
            .with_managed_devices(vec![make_win_device()])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_policy_summaries(
                POLICY_WIN_AV,
                vec![json!({
                    "id": "sum-1",
                    "settingName": setting_name,
                    "compliantDeviceCount": 1,
                })],
            )
            .with_protection_state(DEV_WIN_OK, make_protection());
        let collected = observe_with_fetch(&pass_graph, TENANT_ID, &settings).await;
        assert_eq!(
            collected.receipt.antimalware_policy.outcome,
            Outcome::Passed,
            "expected Passed for verified setting {setting_name}"
        );
        assert_all_replay("acme", &collected);
    }

    // (e) @2 replay judge rejects tampered unverifiedPolicyIds (non-subset, duplicates, unsorted,
    // and overlap with missingPolicyIds), and forces InsufficientEvidence when unverified is set.
    let am_judge_v2 = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == ANTIMALWARE_POLICY.id
                && judge.rule_version == ANTIMALWARE_POLICY.version
        })
        .unwrap();
    let two_policy_settings = Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
        .with(
            SELECTED_COMPLIANCE_POLICY_IDS.key,
            SettingValue::Names {
                names: vec!["pol-a".to_owned(), "pol-b".to_owned()],
            },
        )
        .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
        .with(
            INCLUDED_OWNER_TYPES.key,
            SettingValue::Names {
                names: vec!["company".to_owned()],
            },
        );
    let make_judged_v2 = |missing: Value, unverified: Value| {
        json!({
            "selectedPolicyIds": ["pol-a", "pol-b"],
            "excludedDeviceIds": [],
            "missingPolicyIds": missing,
            "unverifiedPolicyIds": unverified,
            "allPolicyStatusesComplete": true,
            "windowsByOwner": [{
                "ownerType": "company",
                "compliant": 1,
                "oldestCompliantAt": recent.to_rfc3339(),
                "nonCompliant": 0,
                "newestNonCompliantAt": null,
                "undecided": 0
            }]
        })
    };
    assert_eq!(
        (am_judge_v2.judge)(&portable::Judged {
            settings: two_policy_settings.clone(),
            judged: &make_judged_v2(json!([]), json!(["pol-b"])),
            finished_at: now,
        }),
        Some(ContractOutcome::InsufficientEvidence)
    );
    for invalid_payload in [
        // Overlap between missingPolicyIds and unverifiedPolicyIds
        make_judged_v2(json!(["pol-a"]), json!(["pol-a"])),
        // Unverified ID not in selectedPolicyIds
        make_judged_v2(json!([]), json!(["pol-unknown"])),
        // Duplicate unverified ID
        make_judged_v2(json!([]), json!(["pol-a", "pol-a"])),
        // Unsorted unverified IDs
        make_judged_v2(json!([]), json!(["pol-b", "pol-a"])),
    ] {
        assert_eq!(
            (am_judge_v2.judge)(&portable::Judged {
                settings: two_policy_settings.clone(),
                judged: &invalid_payload,
                finished_at: now,
            }),
            None
        );
    }

    // (f) Historical @1 portable bundle (via crate-local RULES + V1_RULES) and historical @1
    // receipt still replay cleanly offline.
    let v1_judged = json!({
        "selectedPolicyIds": [POLICY_WIN_AV],
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "missingPolicyIds": [],
        "allPolicyStatusesComplete": true,
        "windowsByOwner": [{
            "ownerType": "company",
            "compliant": 1,
            "oldestCompliantAt": recent.to_rfc3339(),
            "nonCompliant": 0,
            "newestNonCompliantAt": null,
            "undecided": 0
        }]
    });
    let v1_check = CheckResult::new(
        Collection {
            rule: ANTIMALWARE_POLICY_V1,
            target: Target {
                id: TENANT_ID.to_owned(),
                name: format!("Microsoft Intune tenant {TENANT_ID}"),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "deviceCompliancePolicies".to_owned(),
                    "managedDevices".to_owned(),
                ],
                window_from: None,
                as_of: now,
                collector_version: "microsoft-intune-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        ContractOutcome::Passed,
        vec![Observation {
            key: "summary".to_owned(),
            label: "Historical @1 summary".to_owned(),
            detail: "1 of 1 Windows computers compliant.".to_owned(),
            source: "Microsoft Graph v1.0 (Intune)".to_owned(),
            observed_at: now,
        }],
        "Historical @1 anti-malware policy check.".to_owned(),
    )
    .with_judged(v1_judged)
    .with_settings(settings.antimalware_policy.clone());
    let v1_bundle = portable::export("acme", &v1_check).unwrap();
    let v1_verified = v1_bundle
        .replay_judged(RULES.into_iter().chain(V1_RULES), &JUDGES)
        .expect("historical @1 antimalware portable bundle must replay offline");
    assert_eq!(v1_verified.outcome, ContractOutcome::Passed);

    // Historical @1 receipt with empty setting_summaries replays to Passed under @1 while @2
    // evaluates the same snapshot to InsufficientEvidence.
    let empty_summary_graph = FakeGraph::new()
        .with_managed_devices(vec![make_win_device()])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_policy_summaries(POLICY_WIN_AV, vec![])
        .with_protection_state(DEV_WIN_OK, make_protection());
    let collected_empty = observe_with_fetch(&empty_summary_graph, TENANT_ID, &settings).await;
    assert_eq!(
        collected_empty.receipt.antimalware_policy.outcome,
        Outcome::InsufficientEvidence
    );
    let mut v1_receipt: Receipt = collected_empty.receipt.clone();
    v1_receipt.receipt_version = RECEIPT_V1_VERSION.to_owned();
    let replayed_v1 = v1_receipt
        .replay()
        .expect("historical @1 receipt must replay");
    assert_eq!(replayed_v1.antimalware_policy, Outcome::Passed);
}

#[derive(Clone)]
struct ScriptedHttpResponse {
    status: axum::http::StatusCode,
    retry_after: Option<String>,
    body: Value,
}

async fn start_scripted_http_server(
    responses: Vec<ScriptedHttpResponse>,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    use axum::{
        extract::State,
        handler::Handler,
        http::header,
        response::{IntoResponse, Response},
    };

    #[derive(Clone)]
    struct ScriptedState {
        responses: Arc<Vec<ScriptedHttpResponse>>,
        hits: Arc<AtomicUsize>,
    }

    async fn handle(State(state): State<ScriptedState>) -> Response {
        let index = state.hits.fetch_add(1, Ordering::SeqCst);
        let scripted = state
            .responses
            .get(index)
            .or_else(|| state.responses.last())
            .cloned()
            .unwrap();
        let mut response = (scripted.status, axum::Json(scripted.body)).into_response();
        if let Some(value) = scripted.retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, value.parse().unwrap());
        }
        response
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let state = ScriptedState {
        responses: Arc::new(responses),
        hits: hits.clone(),
    };
    let app = handle.with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    (origin, hits, task)
}

#[tokio::test]
async fn intune_graph_retries_http_429_with_retry_after_and_exponential_backoff() {
    // Unit tests for RFC 9110 Retry-After parsing (delay-seconds, HTTP-date, past date, invalid).
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        retry_after("5", fixed_now),
        Some(std::time::Duration::from_secs(5))
    );
    assert_eq!(retry_after("0", fixed_now), Some(std::time::Duration::ZERO));
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 10:00:07 GMT", fixed_now),
        Some(std::time::Duration::from_secs(7))
    );
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 09:59:00 GMT", fixed_now),
        Some(std::time::Duration::ZERO)
    );
    assert_eq!(retry_after("not-a-valid-header", fixed_now), None);
    assert_eq!(retry_after("", fixed_now), None);

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // (a1) Transient 429 with Retry-After: 0 falls back to backoff_unit and recovers to 200.
    let (origin, hits, task) = start_scripted_http_server(vec![
        ScriptedHttpResponse {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some("0".to_owned()),
            body: json!({ "error": { "code": "TooManyRequests" } }),
        },
        ScriptedHttpResponse {
            status: axum::http::StatusCode::OK,
            retry_after: None,
            body: json!({ "value": [] }),
        },
    ])
    .await;
    let graph = IntuneGraph::new(
        client.clone(),
        "tok".to_owned(),
        Instant::now() + std::time::Duration::from_secs(5),
    )
    .with_origin(&origin)
    .with_backoff_unit(std::time::Duration::from_millis(1));
    let res = graph
        .get(format!("{origin}/v1.0/deviceManagement/managedDevices"))
        .await;
    assert_eq!(res, Ok(json!({ "value": [] })));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    task.abort();

    // (a2) Transient 429 with HTTP-date Retry-After recovers to 200.
    let future_http_date = (Utc::now() + Duration::seconds(1))
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    let (origin, hits, task) = start_scripted_http_server(vec![
        ScriptedHttpResponse {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(future_http_date),
            body: json!({ "error": { "code": "TooManyRequests" } }),
        },
        ScriptedHttpResponse {
            status: axum::http::StatusCode::OK,
            retry_after: None,
            body: json!({ "value": [] }),
        },
    ])
    .await;
    let graph = IntuneGraph::new(
        client.clone(),
        "tok".to_owned(),
        Instant::now() + std::time::Duration::from_secs(5),
    )
    .with_origin(&origin)
    .with_backoff_unit(std::time::Duration::from_millis(1));
    let res = graph
        .get(format!("{origin}/v1.0/deviceManagement/managedDevices"))
        .await;
    assert_eq!(res, Ok(json!({ "value": [] })));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    task.abort();

    // (b) Transient 429s without Retry-After use exponential backoff and recover to 200.
    let (origin, hits, task) = start_scripted_http_server(vec![
        ScriptedHttpResponse {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            retry_after: None,
            body: json!({ "error": { "code": "TooManyRequests" } }),
        },
        ScriptedHttpResponse {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            retry_after: None,
            body: json!({ "error": { "code": "TooManyRequests" } }),
        },
        ScriptedHttpResponse {
            status: axum::http::StatusCode::OK,
            retry_after: None,
            body: json!({ "value": [] }),
        },
    ])
    .await;
    let graph = IntuneGraph::new(
        client.clone(),
        "tok".to_owned(),
        Instant::now() + std::time::Duration::from_secs(5),
    )
    .with_origin(&origin)
    .with_backoff_unit(std::time::Duration::from_millis(1));
    let res = graph
        .get(format!("{origin}/v1.0/deviceManagement/managedDevices"))
        .await;
    assert_eq!(res, Ok(json!({ "value": [] })));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    task.abort();

    // (c) BACKOFF_DOUBLINGS + 2 consecutive 429s stop with GraphError::RateLimited after
    // exactly BACKOFF_DOUBLINGS + 2 attempts.
    let (origin, hits, task) = start_scripted_http_server(vec![ScriptedHttpResponse {
        status: axum::http::StatusCode::TOO_MANY_REQUESTS,
        retry_after: None,
        body: json!({ "error": { "code": "TooManyRequests" } }),
    }])
    .await;
    let graph = IntuneGraph::new(
        client.clone(),
        "tok".to_owned(),
        Instant::now() + std::time::Duration::from_secs(5),
    )
    .with_origin(&origin)
    .with_backoff_unit(std::time::Duration::from_millis(1));
    let res = graph
        .get(format!("{origin}/v1.0/deviceManagement/managedDevices"))
        .await;
    assert_eq!(res, Err(GraphError::RateLimited));
    assert_eq!(hits.load(Ordering::SeqCst), BACKOFF_DOUBLINGS as usize + 2);
    task.abort();

    // (d) Retry-After: 3600 (and far-future HTTP-date) exceeding remaining deadline fail
    // immediately with GraphError::RateLimited after 1 attempt.
    let far_http_date = (Utc::now() + Duration::hours(1))
        .format("%a, %d %b %Y %H:%M:%S GMT")
        .to_string();
    for retry_header in ["3600".to_owned(), far_http_date] {
        let (origin, hits, task) = start_scripted_http_server(vec![ScriptedHttpResponse {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(retry_header),
            body: json!({ "error": { "code": "TooManyRequests" } }),
        }])
        .await;
        let started = Instant::now();
        let graph = IntuneGraph::new(
            client.clone(),
            "tok".to_owned(),
            Instant::now() + std::time::Duration::from_secs(5),
        )
        .with_origin(&origin)
        .with_backoff_unit(std::time::Duration::from_millis(1));
        let res = graph
            .get(format!("{origin}/v1.0/deviceManagement/managedDevices"))
            .await;
        assert_eq!(res, Err(GraphError::RateLimited));
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        task.abort();
    }
}

#[tokio::test]
async fn defender_protection_state_fails_on_critical_product_status_flags() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    let run_with_product_status = |product_status: Value, reported_at: DateTime<Utc>| {
        let mut protection = protection_state_json(
            Some(true),
            Some(true),
            Some(true),
            Some(false),
            Some(reported_at),
        );
        protection["productStatus"] = product_status;
        let graph = FakeGraph::new()
            .with_managed_devices(vec![managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            )])
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
            .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "priya@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_protection_state(DEV_WIN_OK, protection);
        let settings = settings.clone();
        async move { observe_with_fetch(&graph, TENANT_ID, &settings).await }
    };

    // Every one of the 8 critical windowsDefenderProductStatus flags fails the device even when
    // all 4 booleans are healthy.
    for (_, flag_name) in CRITICAL_DEFENDER_PRODUCT_STATUS_FLAGS {
        let collected = run_with_product_status(json!(flag_name), recent).await;
        assert_eq!(
            collected.receipt.defender_protection_state.outcome,
            Outcome::Failed,
            "critical flag {flag_name} must fail"
        );
        assert_eq!(
            collected.receipt.defender_protection_state.devices[0].standing,
            DefenderStanding::ProtectionOff,
            "critical flag {flag_name} must mark ProtectionOff"
        );
        assert!(
            collected.receipt.defender_protection_state.devices[0]
                .reason
                .contains(flag_name)
        );
        assert_all_replay("acme", &collected);
    }

    // Comma-separated flag combinations (case-insensitive) and numeric bitmasks (string and JSON
    // number) fail the device.
    for critical_value in [
        json!("systemInitiatedScanInProgress, avSignaturesOutOfDate"),
        json!("SYSTEMINITIATEDSCANINPROGRESS, SERVICENOTRUNNING"),
        json!("1"),
        json!("33"),
        json!(1),
        json!(33),
        json!(1_048_576),
    ] {
        let collected = run_with_product_status(critical_value.clone(), recent).await;
        assert_eq!(
            collected.receipt.defender_protection_state.outcome,
            Outcome::Failed,
            "expected Failed for productStatus={critical_value}"
        );
        assert_eq!(
            collected.receipt.defender_protection_state.devices[0].standing,
            DefenderStanding::ProtectionOff
        );
        assert_all_replay("acme", &collected);
    }
    assert_eq!(
        assess_defender_product_status(Some("33")),
        ProductStatusVerdict::Critical(vec!["avSignaturesOutOfDate", "serviceNotRunning"])
    );

    // Healthy status values (including documented non-critical flags and JSON numbers) pass.
    for healthy_value in [
        json!("noStatus"),
        json!("0"),
        json!(0),
        json!("noStatusFlagsSet"),
        json!("524288"),
        json!(524_288),
        json!("systemInitiatedScanInProgress"),
        json!("512"),
    ] {
        let collected = run_with_product_status(healthy_value.clone(), recent).await;
        assert_eq!(
            collected.receipt.defender_protection_state.outcome,
            Outcome::Passed,
            "expected Passed for productStatus={healthy_value}"
        );
        assert_eq!(
            collected.receipt.defender_protection_state.devices[0].standing,
            DefenderStanding::Protected
        );
        assert_all_replay("acme", &collected);
    }

    // Null, empty, unrecognized tokens, and unknown high bitmasks fail closed to
    // InsufficientEvidence (ProtectionFieldsUnknown).
    for unknown_value in [
        Value::Null,
        json!(""),
        json!("unknownFutureFlag"),
        json!("33554432"),
        json!(33_554_432),
    ] {
        let collected = run_with_product_status(unknown_value.clone(), recent).await;
        assert_eq!(
            collected.receipt.defender_protection_state.outcome,
            Outcome::InsufficientEvidence,
            "expected InsufficientEvidence for productStatus={unknown_value}"
        );
        assert_eq!(
            collected.receipt.defender_protection_state.devices[0].standing,
            DefenderStanding::ProtectionFieldsUnknown
        );
        assert_all_replay("acme", &collected);
    }

    // Stale lastReportedDateTime still returns ReportStale before checking productStatus.
    let stale = now - Duration::days(15);
    let collected_stale = run_with_product_status(json!("serviceNotRunning"), stale).await;
    assert_eq!(
        collected_stale.receipt.defender_protection_state.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_stale.receipt.defender_protection_state.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert_all_replay("acme", &collected_stale);

    // Historical @1 receipt replays cleanly (passing when productStatus was critical/null under
    // @1's 4-boolean rules), and historical @1 portable bundle replays via crate-local
    // RULES.into_iter().chain(V1_RULES).
    let collected_critical = run_with_product_status(json!("serviceNotRunning"), recent).await;
    assert_eq!(
        collected_critical.receipt.defender_protection_state.outcome,
        Outcome::Failed
    );
    let mut v1_receipt: Receipt = collected_critical.receipt.clone();
    v1_receipt.receipt_version = RECEIPT_V1_VERSION.to_owned();
    let replayed_v1 = v1_receipt
        .replay()
        .expect("historical @1 defender receipt must replay");
    assert_eq!(replayed_v1.defender_protection_state, Outcome::Passed);

    let v1_judged = json!({
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "windowsByOwner": [{
            "ownerType": "company",
            "protected": 1,
            "oldestProtectedReportAt": recent.to_rfc3339(),
            "unprotected": 0,
            "newestUnprotectedReportAt": null,
            "undecided": 0
        }]
    });
    let v1_check = CheckResult::new(
        Collection {
            rule: DEFENDER_PROTECTION_STATE_V1,
            target: Target {
                id: TENANT_ID.to_owned(),
                name: format!("Microsoft Intune tenant {TENANT_ID}"),
            },
            run: CollectionRun {
                requested_scope: vec![
                    "managedDevices".to_owned(),
                    "windowsProtectionState".to_owned(),
                ],
                window_from: None,
                as_of: now,
                collector_version: "microsoft-intune-collector@1",
                started_at: now,
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        ContractOutcome::Passed,
        vec![Observation {
            key: "summary".to_owned(),
            label: "Historical @1 Defender summary".to_owned(),
            detail: "1 of 1 Windows computers protected.".to_owned(),
            source: "Microsoft Graph v1.0 (Intune)".to_owned(),
            observed_at: now,
        }],
        "Historical @1 Defender protection state check.".to_owned(),
    )
    .with_judged(v1_judged)
    .with_settings(settings.defender_protection_state.clone());
    let v1_bundle = portable::export("acme", &v1_check).unwrap();
    let v1_verified = v1_bundle
        .replay_judged(RULES.into_iter().chain(V1_RULES), &JUDGES)
        .expect("historical @1 Defender portable bundle must replay offline");
    assert_eq!(v1_verified.outcome, ContractOutcome::Passed);
}

#[tokio::test]
async fn disk_encryption_evaluates_all_six_platforms_and_statement_avoids_mechanism_overclaim() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    let all_platforms: Vec<String> = Platform::ALL
        .iter()
        .map(|platform| platform.as_str().to_owned())
        .collect();
    let mut settings = configured_settings();
    settings.disk_encryption = settings.disk_encryption.with(
        INCLUDED_PLATFORMS.key,
        SettingValue::Names {
            names: all_platforms,
        },
    );

    let fleet_specs = [
        ("dev-win", "Windows", "10.0.22631"),
        ("dev-mac", "macOS", "15.2"),
        ("dev-ios", "iOS", "18.1"),
        ("dev-ipad", "iPadOS", "18.1"),
        ("dev-android", "Android", "15"),
        ("dev-linux", "Linux", "24.04"),
    ];

    let build_graph = |unencrypted_id: Option<&str>| {
        let devices: Vec<Value> = fleet_specs
            .iter()
            .map(|(id, os, version)| {
                managed_device_json(
                    id,
                    id,
                    id,
                    os,
                    version,
                    Some(unencrypted_id != Some(*id)),
                    "user@northwind.example",
                    Some(recent),
                    "company",
                )
            })
            .collect();
        FakeGraph::new()
            .with_managed_devices(devices)
            .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
            .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
            .with_policy_statuses(
                POLICY_WIN_AV,
                vec![policy_status_json(
                    "dev-win",
                    "dev-win",
                    "user@northwind.example",
                    "compliant",
                    Some(recent),
                )],
            )
            .with_protection_state(
                "dev-win",
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            )
    };

    // All 6 platforms encrypted -> Passed.
    let all_encrypted = observe_with_fetch(&build_graph(None), TENANT_ID, &settings).await;
    assert_eq!(
        all_encrypted.receipt.disk_encryption.outcome,
        Outcome::Passed
    );
    assert_eq!(all_encrypted.receipt.disk_encryption.in_scope, 6);
    assert_eq!(all_encrypted.receipt.disk_encryption.encrypted, 6);
    assert_eq!(all_encrypted.receipt.disk_encryption.not_encrypted, 0);
    assert_all_replay("acme", &all_encrypted);

    // Every individual platform reporting isEncrypted = false fails disk encryption.
    for (id, _, _) in fleet_specs {
        let one_unencrypted =
            observe_with_fetch(&build_graph(Some(id)), TENANT_ID, &settings).await;
        assert_eq!(
            one_unencrypted.receipt.disk_encryption.outcome,
            Outcome::Failed,
            "expected Failed when {id} has isEncrypted=false"
        );
        assert_eq!(one_unencrypted.receipt.disk_encryption.not_encrypted, 1);
        let failing = one_unencrypted
            .receipt
            .disk_encryption
            .devices
            .iter()
            .find(|device| device.id == id)
            .unwrap();
        assert_eq!(failing.standing, DiskEncryptionStanding::NotEncrypted);
        assert_all_replay("acme", &one_unencrypted);
    }

    // Rule statement and catalog disclosure reference managedDevice.isEncrypted across all six
    // platforms and do not claim BitLocker/FileVault-only proof.
    assert!(
        DISK_ENCRYPTION
            .statement
            .contains("managedDevice.isEncrypted")
    );
    assert!(
        !DISK_ENCRYPTION
            .statement
            .contains("(BitLocker on Windows, FileVault on macOS)")
    );
    assert!(
        CATALOG_DISK_ENCRYPTION.versions[0]
            .checks
            .contains("managedDevice.isEncrypted")
    );
    for platform in Platform::ALL {
        assert!(
            DISK_ENCRYPTION.statement.contains(platform.as_str()),
            "expected platform '{}' in DISK_ENCRYPTION.statement",
            platform.as_str()
        );
    }
}

#[tokio::test]
async fn defender_tamper_protection_standalone_pass_fail_and_independence_from_composite_rule() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);

    // 1. Standalone tamper protection passes even when composite defender-protection-state@2 fails
    //    on other Defender flags (malwareProtectionEnabled=false, signatureUpdateOverdue=true,
    //    critical productStatus) — proving the two rules evaluate independently with no new Graph
    //    endpoint.
    let mut degraded_other_flags = protection_state_json(
        Some(false),
        Some(false),
        Some(true),
        Some(true),
        Some(recent),
    );
    degraded_other_flags["productStatus"] = json!("serviceNotRunning");
    let graph_independent = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_protection_state(DEV_WIN_OK, degraded_other_flags);

    let independent =
        observe_with_fetch(&graph_independent, TENANT_ID, &configured_settings()).await;
    assert_eq!(
        independent.receipt.defender_protection_state.outcome,
        Outcome::Failed
    );
    let tamper_pass = independent
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_pass.outcome, Outcome::Passed);
    assert_eq!(tamper_pass.in_scope, 1);
    assert_eq!(tamper_pass.protected, 1);
    assert_eq!(tamper_pass.unprotected, 0);
    assert_eq!(tamper_pass.undecided, 0);
    assert_eq!(tamper_pass.devices[0].standing, DefenderStanding::Protected);
    assert_eq!(tamper_pass.devices[0].tamper_protection_enabled, Some(true));
    assert_all_replay("acme", &independent);

    // 2. Any in-scope Windows device with tamperProtectionEnabled = false fails and names the
    //    affected device in both the assessment reason and check observations.
    let dev_off = "dev-win-tamper-off";
    let graph_fail = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_off,
                "WORKSTATION-OFF-02",
                "SN-OFF-02",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "sam@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(POLICY_WIN_AV, "Win AV")])
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
        .with_policy_statuses(POLICY_WIN_AV, vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            dev_off,
            protection_state_json(
                Some(true),
                Some(true),
                Some(false),
                Some(false),
                Some(recent),
            ),
        );
    let failed = observe_with_fetch(&graph_fail, TENANT_ID, &configured_settings()).await;
    let tamper_fail = failed
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_fail.outcome, Outcome::Failed);
    assert_eq!(tamper_fail.in_scope, 2);
    assert_eq!(tamper_fail.protected, 1);
    assert_eq!(tamper_fail.unprotected, 1);
    assert_eq!(tamper_fail.undecided, 0);
    assert!(tamper_fail.reason.contains("WORKSTATION-OFF-02"));
    assert!(tamper_fail.reason.contains(dev_off));
    let off_device = tamper_fail
        .devices
        .iter()
        .find(|device| device.id == dev_off)
        .unwrap();
    assert_eq!(off_device.standing, DefenderStanding::ProtectionOff);
    assert_eq!(off_device.tamper_protection_enabled, Some(false));
    assert_eq!(off_device.outcome, Some(Outcome::Failed));

    let checks = rules::results("acme", &failed.receipt, &failed.settings, failed.started_at);
    let device_obs = checks
        .defender_tamper_protection
        .observations()
        .iter()
        .find(|obs| obs.key == format!("device-{dev_off}"))
        .expect("failing device observation present");
    assert!(device_obs.detail.contains("WORKSTATION-OFF-02"));
    assert!(device_obs.detail.contains("SN-OFF-02"));
    assert!(device_obs.detail.contains("10.0.22631.4460"));
    assert!(device_obs.detail.contains("tamperProtectionEnabled=false"));
    assert!(
        checks
            .defender_tamper_protection
            .observations()
            .iter()
            .any(|obs| obs.key == "scope-caveat"
                && obs.detail.contains("ChannelAccess")
                && obs.detail.contains("wevtutil")
                && obs.detail.contains("SIEM"))
    );
    assert_all_replay("acme", &failed);

    // 3. Partial-coverage caveat is explicit in rule statement and catalog metadata.
    assert!(
        DEFENDER_TAMPER_PROTECTION
            .statement
            .contains("ChannelAccess")
    );
    assert!(DEFENDER_TAMPER_PROTECTION.statement.contains("wevtutil"));
    assert!(DEFENDER_TAMPER_PROTECTION.statement.contains("SIEM"));
    assert!(
        CATALOG_DEFENDER_TAMPER_PROTECTION.versions[0]
            .checks
            .contains("ChannelAccess")
    );
    assert!(
        CATALOG_DEFENDER_TAMPER_PROTECTION.versions[0]
            .checks
            .contains("SIEM")
    );
}

#[tokio::test]
async fn defender_tamper_protection_insufficient_evidence_cases_never_pass() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);
    let stale = now - Duration::days(15);
    let sentinel = DateTime::parse_from_rfc3339("0001-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // (a) Null/missing windowsProtectionState (404 / 204 / empty) -> InsufficientEvidence naming device.
    let graph_missing_state = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-MISSING-STATE",
            "SN-MS-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![]);
    let res_missing =
        observe_with_fetch(&graph_missing_state, TENANT_ID, &configured_settings()).await;
    let tamper_missing = res_missing
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_missing.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_missing.devices[0].standing,
        DefenderStanding::ProtectionStateMissing
    );
    assert!(tamper_missing.reason.contains("LAPTOP-MISSING-STATE"));
    assert!(tamper_missing.reason.contains(DEV_WIN_OK));
    assert_all_replay("acme", &res_missing);

    // (b) Null tamperProtectionEnabled -> InsufficientEvidence naming device.
    let graph_null_flag = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-NULL-FLAG",
            "SN-NF-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(Some(true), Some(true), None, Some(false), Some(recent)),
        );
    let res_null = observe_with_fetch(&graph_null_flag, TENANT_ID, &configured_settings()).await;
    let tamper_null = res_null
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_null.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_null.devices[0].standing,
        DefenderStanding::ProtectionFieldsUnknown
    );
    assert!(tamper_null.reason.contains("LAPTOP-NULL-FLAG"));
    assert_all_replay("acme", &res_null);

    // (c) Stale lastSyncDateTime (even when windowsProtectionState.lastReportedDateTime is fresh)
    //     and Graph zero-date sentinel -> InsufficientEvidence naming device.
    for stale_sync in [stale, sentinel] {
        let graph_stale_sync = FakeGraph::new()
            .with_managed_devices(vec![managed_device_json(
                DEV_WIN_STALE,
                "LAPTOP-STALE-SYNC",
                "SN-SS-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "pat@northwind.example",
                Some(stale_sync),
                "company",
            )])
            .with_compliance_policies(vec![])
            .with_protection_state(
                DEV_WIN_STALE,
                protection_state_json(
                    Some(true),
                    Some(true),
                    Some(true),
                    Some(false),
                    Some(recent),
                ),
            );
        let res_stale =
            observe_with_fetch(&graph_stale_sync, TENANT_ID, &configured_settings()).await;
        let tamper_stale = res_stale
            .receipt
            .defender_tamper_protection
            .as_ref()
            .unwrap();
        assert_eq!(tamper_stale.outcome, Outcome::InsufficientEvidence);
        assert_eq!(
            tamper_stale.devices[0].standing,
            DefenderStanding::ReportStale
        );
        assert!(tamper_stale.devices[0].reason.contains("lastSyncDateTime"));
        assert!(tamper_stale.reason.contains("LAPTOP-STALE-SYNC"));
        assert_all_replay("acme", &res_stale);
    }

    // (d) Fresh lastSyncDateTime but stale windowsProtectionState.lastReportedDateTime ->
    //     InsufficientEvidence naming device.
    let graph_stale_report = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_STALE,
            "LAPTOP-STALE-REPORT",
            "SN-SR-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "pat@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_STALE,
            protection_state_json(Some(true), Some(true), Some(true), Some(false), Some(stale)),
        );
    let res_stale_report =
        observe_with_fetch(&graph_stale_report, TENANT_ID, &configured_settings()).await;
    let tamper_stale_report = res_stale_report
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_stale_report.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_stale_report.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert!(
        tamper_stale_report.devices[0]
            .reason
            .contains("lastReportedDateTime")
    );
    assert_all_replay("acme", &res_stale_report);

    // (e) Zero in-scope Windows devices (only macOS devices present) -> InsufficientEvidence.
    let graph_no_windows = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_MAC_OK,
            "MACBOOK-02",
            "SN-MAC-02",
            "macOS",
            "15.2",
            Some(true),
            "omar@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![]);
    let res_empty = observe_with_fetch(&graph_no_windows, TENANT_ID, &configured_settings()).await;
    let tamper_empty = res_empty
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_empty.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_empty.in_scope, 0);
    assert_all_replay("acme", &res_empty);

    // (f) Missing DeviceManagementManagedDevices.Read.All (HTTP 403) -> InsufficientEvidence naming
    //     the exact permission.
    let graph_403 = FakeGraph::new()
        .err(managed_devices_url(), GraphError::Refused)
        .with_compliance_policies(vec![]);
    let res_403 = observe_with_fetch(&graph_403, TENANT_ID, &configured_settings()).await;
    let tamper_403 = res_403.receipt.defender_tamper_protection.as_ref().unwrap();
    assert_eq!(tamper_403.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_403.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert!(tamper_403.reason.contains(MANAGED_DEVICES_READ));
    let checks_403 = rules::results(
        "acme",
        &res_403.receipt,
        &res_403.settings,
        res_403.started_at,
    );
    assert!(
        checks_403
            .defender_tamper_protection
            .observations()
            .iter()
            .any(|obs| obs.detail.contains(MANAGED_DEVICES_READ))
    );
    assert_all_replay("acme", &res_403);

    // (g) Incomplete @odata.nextLink pagination -> InsufficientEvidence with PaginationGap, never pass.
    let page2_url =
        "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$skiptoken=tamper-p2";
    let graph_gap = FakeGraph::new()
        .ok(
            managed_devices_url(),
            json!({
                "value": [managed_device_json(
                    DEV_WIN_OK,
                    "LAPTOP-WIN-01",
                    "SN-WIN-01",
                    "Windows",
                    "10.0.22631.4460",
                    Some(true),
                    "priya@northwind.example",
                    Some(recent),
                    "company",
                )],
                "@odata.nextLink": page2_url,
            }),
        )
        .err(page2_url, GraphError::Unavailable)
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_gap = observe_with_fetch(&graph_gap, TENANT_ID, &configured_settings()).await;
    let tamper_gap = res_gap.receipt.defender_tamper_protection.as_ref().unwrap();
    assert_eq!(tamper_gap.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_gap.coverage, CoverageState::Partial);
    assert_eq!(
        tamper_gap.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert_all_replay("acme", &res_gap);

    // (h) HTTP 429 exhaustion on managedDevices or windowsProtectionState -> InsufficientEvidence
    //     with RateLimit, never pass.
    let graph_429 = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-WIN-01",
            "SN-WIN-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .err(
            windows_protection_state_url(DEV_WIN_OK),
            GraphError::RateLimited,
        );
    let res_429 = observe_with_fetch(&graph_429, TENANT_ID, &configured_settings()).await;
    let tamper_429 = res_429.receipt.defender_tamper_protection.as_ref().unwrap();
    assert_eq!(tamper_429.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_429.coverage_reasons, vec![CoverageReason::RateLimit]);
    assert_all_replay("acme", &res_429);
}

#[tokio::test]
async fn defender_tamper_protection_collects_independently_validates_judge_and_preserves_legacy_receipts()
 {
    let now = Utc::now();
    let recent = now - Duration::hours(1);

    // 1. Configuring ONLY defender-tamper-protection (leaving defender-protection-state unset)
    //    still reads windowsProtectionState for tamper-protection's in-scope Windows devices and
    //    passes tamper protection while defender-protection-state stays InsufficientEvidence.
    let mut tamper_only_settings = RuleSettings::defaults();
    tamper_only_settings.defender_tamper_protection =
        Settings::defaults(DEFENDER_TAMPER_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: vec!["company".to_owned()],
                },
            )
            .with(
                EXCLUDED_DEVICE_IDS.key,
                SettingValue::Names {
                    names: vec![DEV_LAB_EXCLUDED.to_owned()],
                },
            );
    let collected_tamper_only =
        observe_with_fetch(&passing_graph(now), TENANT_ID, &tamper_only_settings).await;
    assert_eq!(
        collected_tamper_only
            .receipt
            .defender_protection_state
            .outcome,
        Outcome::InsufficientEvidence
    );
    let tamper_only = collected_tamper_only
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_only.outcome, Outcome::Passed);
    assert_eq!(tamper_only.protected, 1);
    assert_all_replay("acme", &collected_tamper_only);

    // 2. Checked arithmetic overflow and unnormalized settings are rejected by the tamper judge.
    let tamper_judge = JUDGES
        .iter()
        .find(|judge| {
            judge.rule_id == DEFENDER_TAMPER_PROTECTION.id
                && judge.rule_version == DEFENDER_TAMPER_PROTECTION.version
        })
        .expect("defender tamper judge registered");
    let overflow_judged = json!({
        "excludedDeviceIds": [DEV_LAB_EXCLUDED],
        "windowsByOwner": [{
            "ownerType": "company",
            "protected": u32::MAX,
            "oldestProtectedAt": recent.to_rfc3339(),
            "unprotected": 0,
            "newestUnprotectedAt": null,
            "undecided": 1
        }]
    });
    assert_eq!(
        (tamper_judge.judge)(&portable::Judged {
            settings: tamper_only_settings.defender_tamper_protection.clone(),
            judged: &overflow_judged,
            finished_at: now,
        }),
        None
    );

    let unnormalized_settings = Settings::defaults(DEFENDER_TAMPER_PARAMETERS.parameters)
        .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
        .with(
            INCLUDED_OWNER_TYPES.key,
            SettingValue::Names {
                names: vec!["COMPANY".to_owned()],
            },
        );
    assert!(!unnormalized_settings.conforms(DEFENDER_TAMPER_PARAMETERS.parameters));
    let valid_judged = json!({
        "excludedDeviceIds": [],
        "windowsByOwner": [{
            "ownerType": "company",
            "protected": 1,
            "oldestProtectedAt": recent.to_rfc3339(),
            "unprotected": 0,
            "newestUnprotectedAt": null,
            "undecided": 0
        }]
    });
    assert_eq!(
        (tamper_judge.judge)(&portable::Judged {
            settings: unnormalized_settings,
            judged: &valid_judged,
            finished_at: now,
        }),
        None
    );
    assert_eq!(
        DEFENDER_TAMPER_PARAMETERS.rule_id,
        DEFENDER_TAMPER_PROTECTION.id
    );

    // 3. Historical @2 and @1 JSON receipts persisted before IAN-524 (without
    //    `defenderTamperProtection` on `parameters` or top-level `Receipt`) deserialize cleanly
    //    and replay offline to their exact historical outcomes.
    let current = observe_with_fetch(&passing_graph(now), TENANT_ID, &configured_settings()).await;
    assert_eq!(current.receipt.receipt_version, RECEIPT_VERSION);
    for legacy_version in [RECEIPT_V2_VERSION, RECEIPT_V1_VERSION] {
        let mut legacy_json = serde_json::to_value(&current.receipt).unwrap();
        legacy_json["receiptVersion"] = json!(legacy_version);
        legacy_json
            .as_object_mut()
            .unwrap()
            .remove("defenderTamperProtection");
        legacy_json["parameters"]
            .as_object_mut()
            .unwrap()
            .remove("defenderTamperProtection");

        let parsed: Receipt = serde_json::from_value(legacy_json)
            .expect("legacy receipt without defenderTamperProtection must deserialize");
        assert!(parsed.defender_tamper_protection.is_none());
        assert!(!parsed.parameters.decided_for(DEFENDER_TAMPER_PROTECTION.id));
        assert!(parsed.parameters.decided_for(DEFENDER_PROTECTION_STATE.id));
        let replayed = parsed
            .replay()
            .expect("legacy receipt must replay cleanly offline");
        assert_eq!(replayed.overall, Outcome::Passed);
        assert_eq!(replayed.defender_tamper_protection, None);
    }
}

#[tokio::test]
async fn defender_rules_isolate_per_device_protection_state_errors_across_divergent_scopes() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let healthy_state = || {
        protection_state_json(
            Some(true),
            Some(true),
            Some(true),
            Some(false),
            Some(recent),
        )
    };
    let make_defender_settings = |owners: &[&str], excluded: &[&str]| {
        let mut settings = Settings::defaults(DEFENDER_PROTECTION_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: owners.iter().map(|value| (*value).to_owned()).collect(),
                },
            );
        if !excluded.is_empty() {
            settings = settings.with(
                EXCLUDED_DEVICE_IDS.key,
                SettingValue::Names {
                    names: excluded.iter().map(|value| (*value).to_owned()).collect(),
                },
            );
        }
        settings
    };
    let make_tamper_settings = |owners: &[&str], excluded: &[&str]| {
        let mut settings = Settings::defaults(DEFENDER_TAMPER_PARAMETERS.parameters)
            .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
            .with(
                INCLUDED_OWNER_TYPES.key,
                SettingValue::Names {
                    names: owners.iter().map(|value| (*value).to_owned()).collect(),
                },
            );
        if !excluded.is_empty() {
            settings = settings.with(
                EXCLUDED_DEVICE_IDS.key,
                SettingValue::Names {
                    names: excluded.iter().map(|value| (*value).to_owned()).collect(),
                },
            );
        }
        settings
    };

    // 1. HTTP 500 on a personal Windows device in scope of defender-protection-state ONLY does
    //    not downgrade defender-tamper-protection (scoped to company only) or leak its device ID.
    let dev_corp = "dev-corp-01";
    let dev_def_only = "dev-def-only-99";
    let mut settings_1 = configured_settings();
    settings_1.defender_protection_state = make_defender_settings(&["company", "personal"], &[]);
    settings_1.defender_tamper_protection = make_tamper_settings(&["company"], &[]);
    let graph_1 = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                dev_corp,
                "CORP-WIN-01",
                "SN-CORP-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_def_only,
                "BYOD-WIN-99",
                "SN-BYOD-99",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "byod@northwind.example",
                Some(recent),
                "personal",
            ),
        ])
        .with_compliance_policies(vec![])
        .with_protection_state(dev_corp, healthy_state())
        .err(
            windows_protection_state_url(dev_def_only),
            GraphError::Unavailable,
        );
    let collected_1 = observe_with_fetch(&graph_1, TENANT_ID, &settings_1).await;
    assert_eq!(
        collected_1.receipt.inputs.protection_states_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(
        collected_1
            .receipt
            .inputs
            .protection_state_errors
            .get(dev_def_only),
        Some(&SourceError::Unavailable)
    );
    let defender_1 = &collected_1.receipt.defender_protection_state;
    assert_eq!(defender_1.outcome, Outcome::InsufficientEvidence);
    assert_eq!(defender_1.coverage, CoverageState::Partial);
    assert_eq!(
        defender_1.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(defender_1.in_scope, 2);
    assert_eq!(defender_1.protected, 1);
    assert_eq!(defender_1.undecided, 1);

    let tamper_1 = collected_1
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_1.outcome, Outcome::Passed);
    assert_eq!(tamper_1.coverage, CoverageState::Complete);
    assert!(tamper_1.coverage_reasons.is_empty());
    assert_eq!(tamper_1.in_scope, 1);
    assert_eq!(tamper_1.protected, 1);
    assert_eq!(tamper_1.unprotected, 0);
    assert_eq!(tamper_1.undecided, 0);

    let checks_1 = rules::results(
        "acme",
        &collected_1.receipt,
        &collected_1.settings,
        collected_1.started_at,
    );
    let def_err_obs_1 = checks_1
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("defender rule should report its in-scope protection-state error");
    assert!(def_err_obs_1.detail.contains("1 device(s) not read"));
    assert!(def_err_obs_1.detail.contains(dev_def_only));
    assert!(!def_err_obs_1.detail.contains(dev_corp));
    assert!(
        !checks_1
            .defender_tamper_protection
            .observations()
            .iter()
            .any(|obs| obs.key == "source-windows-protection-state")
    );
    assert!(
        !checks_1
            .defender_tamper_protection
            .observations()
            .iter()
            .any(|obs| obs.key.contains(dev_def_only) || obs.detail.contains(dev_def_only))
    );
    assert_all_replay("acme", &collected_1);

    // 2. Reverse direction: HTTP 500 on a company Windows device excluded ONLY from
    //    defender-protection-state fails tamper protection while defender-protection-state passes
    //    cleanly with no out-of-scope device ID leak.
    let dev_tamper_only = "dev-tamper-only-99";
    let mut settings_2 = configured_settings();
    settings_2.defender_protection_state = make_defender_settings(&["company"], &[dev_tamper_only]);
    settings_2.defender_tamper_protection = make_tamper_settings(&["company"], &[]);
    let graph_2 = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                dev_corp,
                "CORP-WIN-01",
                "SN-CORP-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_tamper_only,
                "LAB-WIN-99",
                "SN-LAB-99",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "lab@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![])
        .with_protection_state(dev_corp, healthy_state())
        .err(
            windows_protection_state_url(dev_tamper_only),
            GraphError::Unavailable,
        );
    let collected_2 = observe_with_fetch(&graph_2, TENANT_ID, &settings_2).await;
    let defender_2 = &collected_2.receipt.defender_protection_state;
    assert_eq!(defender_2.outcome, Outcome::Passed);
    assert_eq!(defender_2.coverage, CoverageState::Complete);
    assert!(defender_2.coverage_reasons.is_empty());
    assert_eq!(defender_2.in_scope, 1);
    assert_eq!(defender_2.protected, 1);
    assert_eq!(defender_2.unprotected, 0);
    assert_eq!(defender_2.undecided, 0);

    let tamper_2 = collected_2
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_2.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_2.coverage, CoverageState::Partial);
    assert_eq!(
        tamper_2.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(tamper_2.in_scope, 2);
    assert_eq!(tamper_2.protected, 1);
    assert_eq!(tamper_2.undecided, 1);

    let checks_2 = rules::results(
        "acme",
        &collected_2.receipt,
        &collected_2.settings,
        collected_2.started_at,
    );
    assert!(
        !checks_2
            .defender_protection_state
            .observations()
            .iter()
            .any(|obs| obs.key == "source-windows-protection-state")
    );
    assert!(
        !checks_2
            .defender_protection_state
            .observations()
            .iter()
            .filter(|obs| !obs.key.starts_with("setting-"))
            .any(|obs| obs.key.contains(dev_tamper_only) || obs.detail.contains(dev_tamper_only))
    );
    let tamper_err_obs_2 = checks_2
        .defender_tamper_protection
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("tamper rule should report its in-scope protection-state error");
    assert!(tamper_err_obs_2.detail.contains("1 device(s) not read"));
    assert!(tamper_err_obs_2.detail.contains(dev_tamper_only));
    assert!(!tamper_err_obs_2.detail.contains(dev_corp));
    assert_all_replay("acme", &collected_2);

    // 3. HTTP 500 on a tamper-in-scope device (read first in BTreeMap ID order) + HTTP 403 on a
    //    defender-only device must NOT report missing permission on tamper protection.
    let dev_tamper_500 = "dev-a-tamper-500";
    let dev_def_403 = "dev-z-def-403";
    let mut settings_3 = configured_settings();
    settings_3.defender_protection_state = make_defender_settings(&["personal"], &[]);
    settings_3.defender_tamper_protection = make_tamper_settings(&["company"], &[]);
    let graph_3 = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                dev_tamper_500,
                "CORP-500",
                "SN-CORP-500",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_def_403,
                "BYOD-403",
                "SN-BYOD-403",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "byod@northwind.example",
                Some(recent),
                "personal",
            ),
        ])
        .with_compliance_policies(vec![])
        .err(
            windows_protection_state_url(dev_tamper_500),
            GraphError::Unavailable,
        )
        .err(
            windows_protection_state_url(dev_def_403),
            GraphError::Refused,
        );
    let collected_3 = observe_with_fetch(&graph_3, TENANT_ID, &settings_3).await;
    assert_eq!(
        collected_3.receipt.inputs.protection_states_error,
        Some(SourceError::MissingPermission)
    );
    assert!(
        collected_3
            .receipt
            .inputs
            .missing_permissions
            .iter()
            .any(|perm| perm == MANAGED_DEVICES_READ)
    );
    assert_eq!(
        collected_3
            .receipt
            .inputs
            .protection_state_errors
            .get(dev_tamper_500),
        Some(&SourceError::Unavailable)
    );
    assert_eq!(
        collected_3
            .receipt
            .inputs
            .protection_state_errors
            .get(dev_def_403),
        Some(&SourceError::MissingPermission)
    );

    let tamper_3 = collected_3
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper_3.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_3.coverage, CoverageState::Partial);
    assert_eq!(
        tamper_3.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert!(!tamper_3.reason.contains(MANAGED_DEVICES_READ));

    let defender_3 = &collected_3.receipt.defender_protection_state;
    assert_eq!(defender_3.outcome, Outcome::InsufficientEvidence);
    assert_eq!(defender_3.coverage, CoverageState::Partial);
    assert_eq!(
        defender_3.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );

    let checks_3 = rules::results(
        "acme",
        &collected_3.receipt,
        &collected_3.settings,
        collected_3.started_at,
    );
    let tamper_obs_3 = checks_3
        .defender_tamper_protection
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("tamper should report its 500 error");
    assert!(tamper_obs_3.detail.contains(dev_tamper_500));
    assert!(!tamper_obs_3.detail.contains(dev_def_403));
    assert!(!tamper_obs_3.detail.contains("403"));
    assert!(!tamper_obs_3.detail.contains(MANAGED_DEVICES_READ));

    let def_obs_3 = checks_3
        .defender_protection_state
        .observations()
        .iter()
        .find(|obs| obs.key == "source-windows-protection-state")
        .expect("defender should report its 403 error");
    assert!(def_obs_3.detail.contains(dev_def_403));
    assert!(def_obs_3.detail.contains("403"));
    assert!(def_obs_3.detail.contains(MANAGED_DEVICES_READ));
    assert!(!def_obs_3.detail.contains(dev_tamper_500));
    assert_all_replay("acme", &collected_3);

    // 4. When one Defender rule has included_owner_types unset while the other fails with HTTP
    //    500, the unset rule reports SettingNotSet only and omits source-windows-protection-state.
    let mut settings_4 = configured_settings();
    settings_4.defender_protection_state =
        Settings::defaults(DEFENDER_PROTECTION_PARAMETERS.parameters);
    settings_4.defender_tamper_protection = make_tamper_settings(&["company"], &[]);
    let graph_4 = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            dev_corp,
            "CORP-WIN-01",
            "SN-CORP-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .err(
            windows_protection_state_url(dev_corp),
            GraphError::Unavailable,
        );
    let collected_4 = observe_with_fetch(&graph_4, TENANT_ID, &settings_4).await;
    let defender_4 = &collected_4.receipt.defender_protection_state;
    assert_eq!(defender_4.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        defender_4.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    let checks_4 = rules::results(
        "acme",
        &collected_4.receipt,
        &collected_4.settings,
        collected_4.started_at,
    );
    assert!(
        !checks_4
            .defender_protection_state
            .observations()
            .iter()
            .any(|obs| obs.key == "source-windows-protection-state")
    );
    assert!(
        checks_4
            .defender_tamper_protection
            .observations()
            .iter()
            .any(
                |obs| obs.key == "source-windows-protection-state" && obs.detail.contains(dev_corp)
            )
    );
    assert_all_replay("acme", &collected_4);
}

#[tokio::test]
async fn defender_tamper_protection_rejects_future_and_unparseable_sync_and_report_timestamps() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // 1. Exact observed_at + 1s boundary for lastSyncDateTime and lastReportedDateTime (Decision
    //    3: strict <= observed_at check) -> ReportStale / InsufficientEvidence + offline replay;
    //    exact observed_at itself passes.
    let graph_ok = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-BOUNDARY",
            "SN-BND-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let base = observe_with_fetch(&graph_ok, TENANT_ID, &settings).await;
    let fixed_observed = base.receipt.inputs.observed_at;
    let params = settings.parameters();

    // Exact observed_at on both timestamps passes.
    let mut snap_exact = base.receipt.inputs.clone();
    snap_exact.managed_devices[0].last_sync_date_time = Some(fixed_observed);
    snap_exact
        .protection_states
        .get_mut(DEV_WIN_OK)
        .unwrap()
        .as_mut()
        .unwrap()
        .last_reported_date_time = Some(fixed_observed);
    let receipt_exact = Receipt::new(snap_exact, params.clone());
    let tamper_exact = receipt_exact.defender_tamper_protection.as_ref().unwrap();
    assert_eq!(tamper_exact.outcome, Outcome::Passed);
    assert_eq!(
        tamper_exact.devices[0].standing,
        DefenderStanding::Protected
    );

    // Future lastSyncDateTime (observed_at + 1s) -> ReportStale / InsufficientEvidence + replay.
    let mut snap_future_sync = base.receipt.inputs.clone();
    snap_future_sync.managed_devices[0].last_sync_date_time =
        Some(fixed_observed + Duration::seconds(1));
    let receipt_future_sync = Receipt::new(snap_future_sync, params.clone());
    let tamper_future_sync = receipt_future_sync
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_future_sync.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_future_sync.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert!(
        tamper_future_sync.devices[0]
            .reason
            .contains("lastSyncDateTime")
    );
    assert_eq!(
        receipt_future_sync
            .replay()
            .unwrap()
            .defender_tamper_protection,
        Some(Outcome::InsufficientEvidence)
    );
    let checks_future_sync =
        rules::results("acme", &receipt_future_sync, &settings, fixed_observed);
    let bundle_future_sync =
        portable::export("acme", &checks_future_sync.defender_tamper_protection).unwrap();
    assert_eq!(
        bundle_future_sync
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Future lastReportedDateTime (observed_at + 1s) -> ReportStale + offline replay.
    let mut snap_future_report = base.receipt.inputs.clone();
    snap_future_report
        .protection_states
        .get_mut(DEV_WIN_OK)
        .unwrap()
        .as_mut()
        .unwrap()
        .last_reported_date_time = Some(fixed_observed + Duration::seconds(1));
    let receipt_future_report = Receipt::new(snap_future_report, params);
    let tamper_future_report = receipt_future_report
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_future_report.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_future_report.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert!(
        tamper_future_report.devices[0]
            .reason
            .contains("lastReportedDateTime")
    );
    assert_eq!(
        receipt_future_report
            .replay()
            .unwrap()
            .defender_tamper_protection,
        Some(Outcome::InsufficientEvidence)
    );
    let checks_future_report =
        rules::results("acme", &receipt_future_report, &settings, fixed_observed);
    let bundle_future_report =
        portable::export("acme", &checks_future_report.defender_tamper_protection).unwrap();
    assert_eq!(
        bundle_future_report
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 2. Unparseable lastSyncDateTime -> ReportStale / InsufficientEvidence + offline replay.
    let mut bad_sync_device = managed_device_json(
        DEV_WIN_OK,
        "LAPTOP-BAD-SYNC",
        "SN-BS-01",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "priya@northwind.example",
        Some(recent),
        "company",
    );
    bad_sync_device["lastSyncDateTime"] = json!("not-a-timestamp");
    let graph_bad_sync = FakeGraph::new()
        .with_managed_devices(vec![bad_sync_device])
        .with_compliance_policies(vec![])
        .with_protection_state(
            DEV_WIN_OK,
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    let res_bad_sync = observe_with_fetch(&graph_bad_sync, TENANT_ID, &settings).await;
    let bad_sync_input = &res_bad_sync.receipt.inputs.managed_devices[0];
    assert!(bad_sync_input.last_sync_unparseable);
    let tamper_bad_sync = res_bad_sync
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_bad_sync.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_bad_sync.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert!(
        tamper_bad_sync.devices[0]
            .reason
            .contains("lastSyncDateTime")
    );
    assert_all_replay("acme", &res_bad_sync);

    // 3. Unparseable lastReportedDateTime -> ReportStale / InsufficientEvidence + offline replay.
    let mut bad_report_state = protection_state_json(
        Some(true),
        Some(true),
        Some(true),
        Some(false),
        Some(recent),
    );
    bad_report_state["lastReportedDateTime"] = json!("not-a-timestamp");
    let graph_bad_report = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-BAD-REPORT",
            "SN-BR-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "company",
        )])
        .with_compliance_policies(vec![])
        .with_protection_state(DEV_WIN_OK, bad_report_state);
    let res_bad_report = observe_with_fetch(&graph_bad_report, TENANT_ID, &settings).await;
    assert!(
        res_bad_report
            .receipt
            .inputs
            .protection_states
            .get(DEV_WIN_OK)
            .unwrap()
            .as_ref()
            .unwrap()
            .last_reported_unparseable
    );
    let tamper_bad_report = res_bad_report
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_bad_report.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        tamper_bad_report.devices[0].standing,
        DefenderStanding::ReportStale
    );
    assert!(
        tamper_bad_report.devices[0]
            .reason
            .contains("lastReportedDateTime")
    );
    assert_all_replay("acme", &res_bad_report);
}

#[tokio::test]
async fn defender_tamper_protection_owner_platform_unknown_and_fail_over_undecided_precedence() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let settings = configured_settings();

    // 1. OwnerTypeUnknown -> InsufficientEvidence + offline replay.
    let graph_owner_unknown = FakeGraph::new()
        .with_managed_devices(vec![managed_device_json(
            DEV_WIN_OK,
            "LAPTOP-OWNER-UNK",
            "SN-OU-01",
            "Windows",
            "10.0.22631.4460",
            Some(true),
            "priya@northwind.example",
            Some(recent),
            "unrecognizedOwner",
        )])
        .with_compliance_policies(vec![]);
    let res_owner = observe_with_fetch(&graph_owner_unknown, TENANT_ID, &settings).await;
    let tamper_owner = res_owner
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_owner.outcome, Outcome::InsufficientEvidence);
    assert_eq!(tamper_owner.in_scope, 1);
    assert_eq!(tamper_owner.undecided, 1);
    assert_eq!(
        tamper_owner.devices[0].standing,
        DefenderStanding::OwnerTypeUnknown
    );
    assert_all_replay("acme", &res_owner);

    // 2. PlatformUnknown (empty and unrecognized OS) -> InsufficientEvidence + non-"Windows
    //    device" wording + offline replay.
    for os in ["", "BeOS"] {
        let graph_platform_unknown = FakeGraph::new()
            .with_managed_devices(vec![managed_device_json(
                DEV_WIN_OK,
                "DEVICE-OS-UNK",
                "SN-PU-01",
                os,
                "",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            )])
            .with_compliance_policies(vec![]);
        let res_platform = observe_with_fetch(&graph_platform_unknown, TENANT_ID, &settings).await;
        let tamper_platform = res_platform
            .receipt
            .defender_tamper_protection
            .as_ref()
            .unwrap();
        assert_eq!(tamper_platform.outcome, Outcome::InsufficientEvidence);
        assert_eq!(tamper_platform.in_scope, 1);
        assert_eq!(tamper_platform.undecided, 1);
        let platform_dev = &tamper_platform.devices[0];
        assert_eq!(platform_dev.standing, DefenderStanding::PlatformUnknown);
        assert!(!platform_dev.reason.contains("Windows device"));
        let checks_platform = rules::results(
            "acme",
            &res_platform.receipt,
            &res_platform.settings,
            res_platform.started_at,
        );
        let obs_platform = checks_platform
            .defender_tamper_protection
            .observations()
            .iter()
            .find(|obs| obs.key == format!("device-{DEV_WIN_OK}"))
            .expect("platform-unknown device observation present");
        assert!(!obs_platform.label.contains("Windows device"));
        assert!(obs_platform.label.contains("DEVICE-OS-UNK"));
        assert_all_replay("acme", &res_platform);
    }

    // 3. tamperProtectionEnabled = false + null: confirmed failure takes precedence over
    //    undecided (Outcome::Failed) in both live evaluation and offline replay.
    let dev_off = "dev-win-tamper-off";
    let dev_null = "dev-win-tamper-null";
    let graph_mixed = FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                dev_off,
                "WORKSTATION-OFF",
                "SN-MIX-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "sam@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                dev_null,
                "WORKSTATION-NULL",
                "SN-MIX-02",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya@northwind.example",
                Some(recent),
                "company",
            ),
        ])
        .with_compliance_policies(vec![])
        .with_protection_state(
            dev_off,
            protection_state_json(
                Some(true),
                Some(true),
                Some(false),
                Some(false),
                Some(recent),
            ),
        )
        .with_protection_state(
            dev_null,
            protection_state_json(Some(true), Some(true), None, Some(false), Some(recent)),
        );
    let res_mixed = observe_with_fetch(&graph_mixed, TENANT_ID, &settings).await;
    let tamper_mixed = res_mixed
        .receipt
        .defender_tamper_protection
        .as_ref()
        .unwrap();
    assert_eq!(tamper_mixed.outcome, Outcome::Failed);
    assert_eq!(tamper_mixed.in_scope, 2);
    assert_eq!(tamper_mixed.protected, 0);
    assert_eq!(tamper_mixed.unprotected, 1);
    assert_eq!(tamper_mixed.undecided, 1);
    let off_dev = tamper_mixed
        .devices
        .iter()
        .find(|device| device.id == dev_off)
        .unwrap();
    assert_eq!(off_dev.standing, DefenderStanding::ProtectionOff);
    assert_eq!(off_dev.outcome, Some(Outcome::Failed));
    let null_dev = tamper_mixed
        .devices
        .iter()
        .find(|device| device.id == dev_null)
        .unwrap();
    assert_eq!(null_dev.standing, DefenderStanding::ProtectionFieldsUnknown);
    assert_eq!(null_dev.outcome, Some(Outcome::InsufficientEvidence));
    assert_all_replay("acme", &res_mixed);
}

#[tokio::test]
async fn defender_tamper_protection_large_windows_fleet_trims_observations_and_replays() {
    let now = Utc::now();
    let recent = now - Duration::hours(1);
    let mut devices: Vec<Value> = (0..250)
        .map(|index| {
            managed_device_json(
                &format!("dev-win-{index:04}"),
                &format!("WIN-LAPTOP-{index:04}"),
                &format!("SN-{index:04}"),
                "Windows",
                "10.0.22631.4460",
                Some(true),
                &format!("user{index}@northwind.example"),
                Some(recent),
                "company",
            )
        })
        .collect();
    devices.push(managed_device_json(
        "dev-win-undecided",
        "WIN-UNDECIDED",
        "SN-ZZY-UNDECIDED",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "undecided@northwind.example",
        Some(recent),
        "company",
    ));
    devices.push(managed_device_json(
        "dev-win-off",
        "WIN-OFF",
        "SN-ZZZ-OFF",
        "Windows",
        "10.0.22631.4460",
        Some(true),
        "broken@northwind.example",
        Some(recent),
        "company",
    ));

    let mut graph = FakeGraph::new()
        .with_managed_devices(devices)
        .with_compliance_policies(vec![]);
    for index in 0..250 {
        graph = graph.with_protection_state(
            &format!("dev-win-{index:04}"),
            protection_state_json(
                Some(true),
                Some(true),
                Some(true),
                Some(false),
                Some(recent),
            ),
        );
    }
    graph = graph
        .with_protection_state(
            "dev-win-undecided",
            protection_state_json(Some(true), Some(true), None, Some(false), Some(recent)),
        )
        .with_protection_state(
            "dev-win-off",
            protection_state_json(
                Some(true),
                Some(true),
                Some(false),
                Some(false),
                Some(recent),
            ),
        );

    let collected = observe_with_fetch(&graph, TENANT_ID, &configured_settings()).await;
    let tamper = collected
        .receipt
        .defender_tamper_protection
        .as_ref()
        .expect("tamper assessment present");
    assert_eq!(tamper.outcome, Outcome::Failed);
    assert_eq!(tamper.in_scope, 252);
    assert_eq!(tamper.protected, 250);
    assert_eq!(tamper.unprotected, 1);
    assert_eq!(tamper.undecided, 1);

    let checks = rules::results(
        "acme",
        &collected.receipt,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits("acme", &checks.defender_tamper_protection));
    let observations = checks.defender_tamper_protection.observations();
    assert!(
        observations
            .iter()
            .any(|obs| obs.key == "devices-not-listed"),
        "large fleet must trim device observations and emit devices-not-listed"
    );
    let has_off = observations
        .iter()
        .any(|obs| obs.key == "device-dev-win-off");
    let has_undecided = observations
        .iter()
        .any(|obs| obs.key == "device-dev-win-undecided");
    let has_tail_protected = observations
        .iter()
        .any(|obs| obs.key == "device-dev-win-0249");
    let kept_protected = observations
        .iter()
        .filter(|obs| obs.key.starts_with("device-dev-win-0"))
        .count();
    assert!(
        has_off,
        "ProtectionOff device must be prioritized and kept after trimming"
    );
    assert!(
        has_undecided,
        "undecided device must be prioritized and kept after trimming"
    );
    assert!(
        kept_protected > 0 && kept_protected < 250,
        "protected devices should fill remaining budget and trim tail (kept {kept_protected})"
    );
    assert!(
        !has_tail_protected,
        "tail protected devices should be trimmed before ProtectionOff/undecided devices"
    );

    let bundle = portable::export("acme", &checks.defender_tamper_protection).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let verified = portable::verify_judged(&bytes[..], &digest, RULES, &JUDGES)
        .expect("large-fleet tamper portable export must verify offline with judge");
    assert_eq!(verified.outcome, ContractOutcome::Failed);
    let replayed = bundle
        .replay_judged(RULES, &JUDGES)
        .expect("large-fleet tamper bundle must replay offline with judge");
    assert_eq!(replayed.outcome, ContractOutcome::Failed);
    assert_all_replay("acme", &collected);
}
