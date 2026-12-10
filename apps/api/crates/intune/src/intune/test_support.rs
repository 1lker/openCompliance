//! Synthetic Microsoft Graph v1.0 fixtures and helpers for Intune unit and router tests.
//! Enabled only in tests or through the `test-support` feature.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use open_compliance_connectors::microsoft_graph::{Fetch, SourceError as GraphError};
use serde_json::{Value, json};

use super::{
    collect::{
        compliance_policies_url, managed_devices_url, policy_device_statuses_url,
        policy_setting_summaries_url, windows_protection_state_url,
    },
    rules::{
        ANTIMALWARE_POLICY_PARAMETERS, DEFENDER_PROTECTION_PARAMETERS, DEFENDER_TAMPER_PARAMETERS,
        DISK_ENCRYPTION_PARAMETERS, EXCLUDED_DEVICE_IDS, INCLUDED_OWNER_TYPES, INCLUDED_PLATFORMS,
        MAX_DAYS_SINCE_LAST_SYNC, RuleSettings, SELECTED_COMPLIANCE_POLICY_IDS,
    },
};
use crate::test_settings::{Settings, Value as SettingValue};

pub const TENANT_ID: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
pub const CLIENT_ID: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
pub const POLICY_WIN_AV: &str = "pol-win-antimalware-01";
pub const DEV_WIN_OK: &str = "dev-win-01";
pub const DEV_MAC_OK: &str = "dev-mac-02";
pub const DEV_WIN_UNENCRYPTED: &str = "dev-win-03";
pub const DEV_WIN_NULL_ENC: &str = "dev-win-04";
pub const DEV_WIN_STALE: &str = "dev-win-05";
pub const DEV_LAB_EXCLUDED: &str = "dev-lab-99";
pub const FAKE_RECOVERY_KEY: &str = "BITLOCKER-RECOVERY-111111-222222-333333-444444";
pub const FAKE_FILEVAULT_KEY: &str = "FILEVAULT-PRK-AAAA-BBBB-CCCC-DDDD";

/// Recorded Microsoft Graph v1.0 responses keyed by exact URL.
#[derive(Default)]
pub struct FakeGraph {
    responses: BTreeMap<String, Result<Value, GraphError>>,
}

impl FakeGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ok(mut self, url: impl Into<String>, body: Value) -> Self {
        self.responses.insert(url.into(), Ok(body));
        self
    }

    pub fn err(mut self, url: impl Into<String>, error: GraphError) -> Self {
        self.responses.insert(url.into(), Err(error));
        self
    }

    pub fn with_managed_devices(self, devices: Vec<Value>) -> Self {
        self.ok(managed_devices_url(), json!({ "value": devices }))
    }

    pub fn with_compliance_policies(self, policies: Vec<Value>) -> Self {
        self.ok(compliance_policies_url(), json!({ "value": policies }))
    }

    pub fn with_policy_statuses(self, policy_id: &str, statuses: Vec<Value>) -> Self {
        self.ok(
            policy_device_statuses_url(policy_id),
            json!({ "value": statuses }),
        )
    }

    pub fn with_policy_summaries(self, policy_id: &str, summaries: Vec<Value>) -> Self {
        self.ok(
            policy_setting_summaries_url(policy_id),
            json!({ "value": summaries }),
        )
    }

    pub fn with_protection_state(self, device_id: &str, body: Value) -> Self {
        self.ok(windows_protection_state_url(device_id), body)
    }
}

impl Fetch for FakeGraph {
    async fn get(&self, url: String) -> Result<Value, GraphError> {
        self.responses
            .get(&url)
            .cloned()
            .unwrap_or(Err(GraphError::NotFound))
    }
}

/// Builds a synthetic `managedDevice` JSON payload, optionally including fake recovery key fields
/// to verify they are dropped at parse time and never persisted.
#[allow(clippy::too_many_arguments)]
pub fn managed_device_json(
    id: &str,
    name: &str,
    serial: &str,
    os: &str,
    os_version: &str,
    is_encrypted: Option<bool>,
    upn: &str,
    last_sync: Option<DateTime<Utc>>,
    owner_type: &str,
) -> Value {
    json!({
        "id": id,
        "deviceName": name,
        "serialNumber": serial,
        "operatingSystem": os,
        "osVersion": os_version,
        "isEncrypted": is_encrypted,
        "userPrincipalName": upn,
        "lastSyncDateTime": last_sync.map(|ts| ts.to_rfc3339()),
        "managedDeviceOwnerType": owner_type,
        "managementAgent": "mdm",
        // Injected unexpected fields that must NEVER be stored or emitted.
        "bitLockerRecoveryKey": FAKE_RECOVERY_KEY,
        "fileVaultRecoveryKey": FAKE_FILEVAULT_KEY,
    })
}

pub fn compliance_policy_json(id: &str, display_name: &str) -> Value {
    json!({
        "id": id,
        "displayName": display_name,
        "@odata.type": "#microsoft.graph.windows10CompliancePolicy",
    })
}

pub fn antimalware_setting_summaries_json() -> Vec<Value> {
    vec![
        json!({
            "id": format!("{POLICY_WIN_AV}_defender"),
            "settingName": "Windows10CompliancePolicy.DefenderEnabled",
            "compliantDeviceCount": 1,
            "nonCompliantDeviceCount": 0,
            "errorDeviceCount": 0,
            "conflictDeviceCount": 0,
            "unknownDeviceCount": 0,
            "notApplicableDeviceCount": 0,
        }),
        json!({
            "id": format!("{POLICY_WIN_AV}_rtp"),
            "settingName": "Windows10CompliancePolicy.RtpEnabled",
            "compliantDeviceCount": 1,
            "nonCompliantDeviceCount": 0,
            "errorDeviceCount": 0,
            "conflictDeviceCount": 0,
            "unknownDeviceCount": 0,
            "notApplicableDeviceCount": 0,
        }),
        json!({
            "id": format!("{POLICY_WIN_AV}_sig"),
            "settingName": "Windows10CompliancePolicy.SignatureOutOfDate",
            "compliantDeviceCount": 1,
            "nonCompliantDeviceCount": 0,
            "errorDeviceCount": 0,
            "conflictDeviceCount": 0,
            "unknownDeviceCount": 0,
            "notApplicableDeviceCount": 0,
        }),
    ]
}

pub fn policy_status_json(
    device_id: &str,
    device_name: &str,
    upn: &str,
    status: &str,
    last_reported: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "id": format!("{POLICY_WIN_AV}_{device_id}_user-1"),
        "deviceDisplayName": device_name,
        "userPrincipalName": upn,
        "status": status,
        "lastReportedDateTime": last_reported.map(|ts| ts.to_rfc3339()),
    })
}

pub fn protection_state_json(
    malware: Option<bool>,
    realtime: Option<bool>,
    tamper: Option<bool>,
    sig_overdue: Option<bool>,
    last_reported: Option<DateTime<Utc>>,
) -> Value {
    json!({
        "malwareProtectionEnabled": malware,
        "realTimeProtectionEnabled": realtime,
        "tamperProtectionEnabled": tamper,
        "signatureUpdateOverdue": sig_overdue,
        "quickScanOverdue": false,
        "productStatus": "noStatus",
        "signatureVersion": "1.421.123.0",
        "lastReportedDateTime": last_reported.map(|ts| ts.to_rfc3339()),
    })
}

/// Complete operator settings for all three critical Intune checks.
pub fn configured_settings() -> RuleSettings {
    let disk_encryption = Settings::defaults(DISK_ENCRYPTION_PARAMETERS.parameters)
        .with(MAX_DAYS_SINCE_LAST_SYNC.key, SettingValue::Days { days: 7 })
        .with(
            INCLUDED_OWNER_TYPES.key,
            SettingValue::Names {
                names: vec!["company".to_owned()],
            },
        )
        .with(
            INCLUDED_PLATFORMS.key,
            SettingValue::Names {
                names: vec!["macos".to_owned(), "windows".to_owned()],
            },
        )
        .with(
            EXCLUDED_DEVICE_IDS.key,
            SettingValue::Names {
                names: vec![DEV_LAB_EXCLUDED.to_owned()],
            },
        );
    let antimalware_policy = Settings::defaults(ANTIMALWARE_POLICY_PARAMETERS.parameters)
        .with(
            SELECTED_COMPLIANCE_POLICY_IDS.key,
            SettingValue::Names {
                names: vec![POLICY_WIN_AV.to_owned()],
            },
        )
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
    let defender_protection_state = Settings::defaults(DEFENDER_PROTECTION_PARAMETERS.parameters)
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
    let defender_tamper_protection = Settings::defaults(DEFENDER_TAMPER_PARAMETERS.parameters)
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
    RuleSettings {
        disk_encryption,
        antimalware_policy,
        defender_protection_state,
        defender_tamper_protection,
    }
}

/// A fully passing synthetic tenant: one encrypted, policy-compliant, Defender-protected Windows
/// laptop; one encrypted macOS laptop; and one unencrypted excluded lab device.
pub fn passing_graph(now: DateTime<Utc>) -> FakeGraph {
    let recent = now - Duration::hours(4);
    FakeGraph::new()
        .with_managed_devices(vec![
            managed_device_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "SN-WIN-01",
                "Windows",
                "10.0.22631.4460",
                Some(true),
                "priya.shah@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                DEV_MAC_OK,
                "MACBOOK-02",
                "SN-MAC-02",
                "macOS",
                "15.2",
                Some(true),
                "omar.ali@northwind.example",
                Some(recent),
                "company",
            ),
            managed_device_json(
                DEV_LAB_EXCLUDED,
                "LAB-BOX-99",
                "SN-LAB-99",
                "Windows",
                "10.0.22631.4460",
                Some(false),
                "lab@northwind.example",
                Some(recent),
                "company",
            ),
            // Personal device with unknown OS must remain out of scope for both assessment and
            // offline portable replay.
            managed_device_json(
                "dev-personal-unknown-os",
                "BYOD-01",
                "SN-BYOD-01",
                "",
                "",
                None,
                "byod@northwind.example",
                Some(recent),
                "personal",
            ),
        ])
        .with_compliance_policies(vec![compliance_policy_json(
            POLICY_WIN_AV,
            "Windows Anti-Malware Baseline",
        )])
        .with_policy_statuses(
            POLICY_WIN_AV,
            vec![policy_status_json(
                DEV_WIN_OK,
                "LAPTOP-WIN-01",
                "priya.shah@northwind.example",
                "compliant",
                Some(recent),
            )],
        )
        .with_policy_summaries(POLICY_WIN_AV, antimalware_setting_summaries_json())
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
}
