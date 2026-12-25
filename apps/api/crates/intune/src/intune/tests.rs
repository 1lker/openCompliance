//! Unit and synthetic fixture tests for the Microsoft Intune connector (`IAN-221`, `IAN-524`).
//! Covers all four critical checks, every acceptance condition, error classification (401 vs 403
//! naming the exact permission vs 429 vs failed page), operator parameter normalization, checked
//! arithmetic, secret/recovery-key redaction, and offline portable export replay.

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::{
    device_roster::Setting,
    microsoft_graph::{Credentials, SourceError as GraphError},
};
use serde_json::json;

use super::{
    Config,
    collect::{SourceError, managed_devices_url, windows_protection_state_url},
    collect::{setting_device_states_url, setting_summaries_url},
    constants::MANAGED_DEVICES_READ,
    observe_with_fetch,
    rules::{
        self, AntimalwareStanding, DefenderStanding, DiskEncryptionStanding, JUDGES, Outcome, RULES,
    },
    test_support::{
        CLIENT_ID, DEV_MAC_OK, DEV_WIN_NULL_ENC, DEV_WIN_OK, DEV_WIN_STALE, FakeGraph,
        POLICY_WIN_AV, TENANT_ID, antimalware_setting_summaries_json, compliance_policy_json,
        configured_settings, managed_device_json, policy_status_json, protection_state_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, portable},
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
async fn null_is_encrypted_and_stale_sync_are_insufficient_evidence_never_pass() {
    let now = Utc::now();
    let recent = now - Duration::hours(2);
    let stale = now - Duration::days(15);
    const FIREWALL_SETTING: &str = "Windows10CompliancePolicy.ActiveFirewallRequired";
    const LOCK_SETTING: &str = "Windows10CompliancePolicy.PasswordMinutesOfInactivityBeforeLock";
    const ANTIVIRUS_SETTING: &str = "Windows10CompliancePolicy.AntivirusRequired";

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
        )
        .ok(
            setting_summaries_url(),
            json!({ "value": [
                { "id": FIREWALL_SETTING, "setting": FIREWALL_SETTING },
                { "id": LOCK_SETTING, "setting": LOCK_SETTING },
                { "id": ANTIVIRUS_SETTING, "setting": ANTIVIRUS_SETTING },
            ]}),
        )
        .ok(
            setting_device_states_url(FIREWALL_SETTING),
            json!({ "value": [{ "deviceId": DEV_WIN_NULL_ENC, "state": "compliant" }] }),
        )
        .ok(
            setting_device_states_url(ANTIVIRUS_SETTING),
            json!({ "value": [{ "deviceId": DEV_WIN_NULL_ENC, "state": "nonCompliant" }] }),
        )
        .ok(
            setting_device_states_url(LOCK_SETTING),
            // One user's row meets the lock, another's could not be judged: not stated.
            json!({ "value": [
                { "deviceId": DEV_WIN_NULL_ENC, "state": "compliant" },
                { "deviceId": DEV_WIN_NULL_ENC, "state": "error" },
            ]}),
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
    let stated = |collected: &super::Collected| {
        let posture = super::rules::device_postures(&collected.receipt).remove(0);
        (posture.screen_lock, posture.firewall, posture.antivirus)
    };
    // The Defender check passes, but the policy says its antivirus is not as required.
    assert_eq!(
        collected_null.receipt.defender_protection_state.outcome,
        Outcome::Passed
    );
    assert_eq!(stated(&collected_null), (None, Some(true), Some(false)));
    // An answer that could not be read is not the same as a question nobody asked: with one side
    // met, the antivirus is met only when the other side was not asked.
    let antivirus = |policy: Option<bool>, policy_unknown: bool, defender_read_failed: bool| {
        let mut receipt = collected_null.receipt.clone();
        let device = receipt.defender_protection_state.devices[0].id.clone();
        let settings = receipt
            .inputs
            .compliance_settings
            .get_mut(&device.to_ascii_lowercase())
            .unwrap();
        settings.antivirus = policy;
        settings.antivirus_unknown = policy_unknown;
        if policy == Some(true) {
            receipt.defender_protection_state.devices[0].standing =
                DefenderStanding::ProtectionStateMissing;
        }
        if defender_read_failed {
            receipt
                .inputs
                .protection_state_errors
                .insert(device, SourceError::RateLimited);
        }
        super::rules::device_postures(&receipt)[0].antivirus
    };
    assert_eq!(antivirus(None, false, false), Some(true));
    assert_eq!(antivirus(None, true, false), None);
    assert_eq!(antivirus(Some(true), false, false), Some(true));
    assert_eq!(antivirus(Some(true), false, true), None);
    // A device whose owner type the settings leave out waits for nothing, and a setting no policy
    // asks for does not wait for the window.
    let mut left_out = collected_null.receipt.clone();
    left_out.parameters.disk_encryption.max_days_since_last_sync = None;
    left_out
        .parameters
        .defender_protection_state
        .excluded_device_ids = vec![DEV_WIN_NULL_ENC.to_owned()];
    left_out.defender_protection_state.devices[0].standing = DefenderStanding::OutOfScope;
    left_out.inputs.compliance_settings.clear();
    let posture = super::rules::device_postures(&left_out).remove(0);
    assert_eq!(posture.left_out, [Setting::Antivirus]);
    assert!(posture.needs_setup.is_empty());
    // Intune cannot report the antivirus of a Mac, so the settings are not the reason.
    let mut mac = left_out.clone();
    mac.inputs.managed_devices[0].operating_system = Some("macOS".to_owned());
    let posture = super::rules::device_postures(&mac).remove(0);
    assert!(posture.left_out.is_empty());
    // Without the owner types the antivirus waits for them, and not for Microsoft Intune.
    left_out.defender_protection_state.devices[0].standing = DefenderStanding::NotDecided;
    let posture = super::rules::device_postures(&left_out).remove(0);
    assert_eq!(posture.needs_setup, [Setting::Antivirus]);
    assert!(posture.left_out.is_empty());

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
        )
        .ok(
            setting_summaries_url(),
            json!({ "value": [
                { "id": FIREWALL_SETTING, "setting": FIREWALL_SETTING },
                { "id": LOCK_SETTING, "setting": LOCK_SETTING },
            ]}),
        )
        .ok(
            setting_device_states_url(FIREWALL_SETTING),
            json!({ "value": [{ "deviceId": DEV_WIN_STALE, "state": "compliant" }] }),
        )
        .ok(
            setting_device_states_url(LOCK_SETTING),
            json!({ "value": [{ "deviceId": DEV_WIN_STALE, "state": "notApplicable" }] }),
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
    assert_eq!(stated(&collected_stale), (None, None, None));
    assert_eq!(
        super::rules::device_postures(&collected_stale.receipt)[0].outdated,
        [Setting::Firewall, Setting::Antivirus]
    );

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
    // The setting listing failed, so what the policies say is unknown; a device that never synced
    // reported nothing that could be too old.
    assert!(
        collected_sentinel.receipt.inputs.compliance_settings[&DEV_WIN_STALE.to_ascii_lowercase()]
            .antivirus_unknown
    );
    assert!(
        super::rules::device_postures(&collected_sentinel.receipt)[0]
            .outdated
            .is_empty()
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
            Some(false),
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
                Some(false),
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

    let checks = rules::results("acme", &res.receipt, &res.settings, res.started_at);
    for check in checks.all() {
        let failed = check.failing_resources();
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].id, format!("device/{DEV_WIN_OK}"));
        assert_eq!(failed[0].name, "LAPTOP-WIN-01");
    }

    let mut inputs = res.receipt.inputs.clone();
    let mut other = inputs.managed_devices[0].clone();
    other.id = "second".to_owned();
    inputs.managed_devices.push(other);
    let settings = &res.settings.disk_encryption;
    let disk = |inputs: &super::collect::Snapshot| {
        let assessment = rules::disk_encryption::assess(
            inputs,
            &rules::DiskEncryptionParameters::from_settings(settings),
        );
        rules::disk_encryption::result("acme", inputs, &assessment, settings, res.started_at)
    };
    assert_eq!(disk(&inputs).failing_resources().len(), 2);
    inputs.managed_devices[1].is_encrypted = None;
    let mixed = disk(&inputs);
    assert_eq!(mixed.outcome(), Outcome::Failed.contract());
    assert!(mixed.failing_resources().is_empty());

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
