//! Test-first unit tests for Microsoft Entra ID Essential Eight rules, provider error-code
//! classification, checked arithmetic, normalization, and offline replay. No test calls Microsoft.

use chrono::{Duration, TimeZone, Utc};
use serde_json::{Value, json};

use super::{PRIYA, Recorded, config, tenant};
use crate::{
    connector_contract::{CheckResult, Outcome, portable},
    entra::{
        collect::{self},
        rules::{self, EssentialEightSettings, JUDGES},
    },
};

const M365_BACKUP_ADMIN: &str = "1707125e-0aa2-4d4d-8655-a7c786c76a25";
const ENTRA_BACKUP_ADMIN: &str = "b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb";
const ENTRA_BACKUP_READER: &str = "f42252d9-5400-4d7b-b9ef-cc582dbb8577";
const SHAREPOINT_ADMIN: &str = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const DIRECTORY_READERS: &str = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b";

const BACKUP_ADMIN_1: &str = "11111111-1111-4111-8111-000000000001";
const BACKUP_ADMIN_2: &str = "11111111-1111-4111-8111-000000000002";

fn fixed_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

pub(super) fn replay_e8(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).unwrap();
    bundle.replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
}

fn principal(id: &str, kind: &str, name: &str) -> Value {
    json!({ "@odata.type": format!("#microsoft.graph.{kind}"), "id": id, "displayName": name })
}

fn assignment(id: &str, kind: &str, name: &str, role: &str) -> Value {
    json!({
        "principalId": id,
        "roleDefinitionId": role,
        "directoryScopeId": "/",
        "principal": principal(id, kind, name)
    })
}

fn device_json(
    id: &str,
    name: &str,
    os: Option<&str>,
    version: Option<&str>,
    enabled: Option<bool>,
    last_sign_in: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "displayName": name,
        "operatingSystem": os,
        "operatingSystemVersion": version,
        "trustType": "AzureAd",
        "isManaged": true,
        "isCompliant": true,
        "accountEnabled": enabled,
        "approximateLastSignInDateTime": last_sign_in
    })
}

pub(super) fn base_tenant_for_e8() -> Recorded {
    let mut fetch = tenant();
    fetch.set(
        collect::roles_url(),
        Ok(json!({ "value": [
            { "id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN },
            { "id": M365_BACKUP_ADMIN, "displayName": "Microsoft 365 Backup Administrator", "templateId": M365_BACKUP_ADMIN },
            { "id": ENTRA_BACKUP_ADMIN, "displayName": "Entra Backup Administrator", "templateId": ENTRA_BACKUP_ADMIN },
            { "id": ENTRA_BACKUP_READER, "displayName": "Entra Backup Reader", "templateId": ENTRA_BACKUP_READER },
            { "id": SHAREPOINT_ADMIN, "displayName": "SharePoint Administrator", "templateId": SHAREPOINT_ADMIN },
            { "id": DIRECTORY_READERS, "displayName": "Directory Readers", "templateId": DIRECTORY_READERS }
        ] })),
    );
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(BACKUP_ADMIN_1, "user", "Nadia Backup", M365_BACKUP_ADMIN),
            assignment(PRIYA, "user", "Priya Reader", DIRECTORY_READERS)
        ] })),
    );
    fetch.set(
        collect::eligible_url(),
        Ok(json!({ "value": [
            assignment(BACKUP_ADMIN_2, "user", "Omar Breakglass", GLOBAL_ADMIN)
        ] })),
    );
    let recent = (fixed_time() - Duration::days(3)).to_rfc3339();
    fetch.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "win11-26h2", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d2", "mac-tahoe", Some("macOS"), Some("26.7.3"), Some(true), Some(&recent)),
            device_json("d3", "retired-win10", Some("Windows"), Some("10.0.19045.5011"), Some(false), Some(&recent))
        ] })),
    );
    fetch.set(
        collect::backup_restore_root_url(),
        Ok(json!({
            "serviceStatus": {
                "status": "enabled",
                "backupServiceConsumer": "firstparty"
            }
        })),
    );
    fetch.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-exch",
                "displayName": "Exchange Daily",
                "status": "active",
                "retentionSettings": [
                    { "interval": "PT10M", "period": "P14D" },
                    { "interval": "P1W", "period": "P365D" }
                ]
            },
            {
                "@odata.type": "#microsoft.graph.sharePointProtectionPolicy",
                "id": "pol-sp",
                "displayName": "SharePoint Daily",
                "status": "active",
                "retentionSettings": [
                    { "interval": "P1D", "period": "P1Y" }
                ]
            },
            {
                "@odata.type": "#microsoft.graph.oneDriveForBusinessProtectionPolicy",
                "id": "pol-od",
                "displayName": "OneDrive Daily",
                "status": "active",
                "retentionSettings": [
                    { "interval": "P1D", "period": "P180D" }
                ]
            }
        ] })),
    );
    let restored_at = (fixed_time() - Duration::days(10)).to_rfc3339();
    fetch.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-exch",
                "status": "completed",
                "restoreJobType": "standard",
                "completedDateTime": restored_at,
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.sharePointRestoreSession",
                "id": "rs-sp",
                "status": "completed",
                "restoreJobType": "standard",
                "completedDateTime": restored_at,
                "restoreSessionArtifactCount": { "total": 3, "completed": 3, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.oneDriveForBusinessRestoreSession",
                "id": "rs-od",
                "status": "completed",
                "restoreJobType": "standard",
                "completedDateTime": restored_at,
                "restoreSessionArtifactCount": { "total": 2, "completed": 2, "failed": 0 }
            }
        ] })),
    );
    fetch
}

pub(super) async fn run_e8(
    fetch: &Recorded,
    settings: &EssentialEightSettings,
) -> [CheckResult; 5] {
    let cfg = config(&[PRIYA]);
    let snapshot = collect::snapshot(fetch, &cfg).await;
    let at = fixed_time();
    rules::essential_eight_results(&snapshot, &cfg, settings, at, at)
}

// ---------------------------------------------------------------------------
// 1. Constants & "No numbers of your own" invariants
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 2. Provider error-code classification (401 != 403; unknown never grants)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 3. Checked arithmetic & ISO 8601 duration parsing
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 4. Test 1: entra_backup_role_assignment_controls (6 controls: E8-RB)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 5. Test 2: entra_device_os_version_inventory (2 controls: E8-PO)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 6. Test 3: entra_m365_backup_policies (1 control: E8-RB ISM-1511)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 7. Test 4: entra_m365_backup_restore_sessions (1 control: E8-RB ISM-1515)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 8. Replay tampering, impossible counts, and setting normalization checks
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// 9. PR #283 P1 & export-size regression tests (283-8..11, 283-1, 283-25)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_session_unknown_future_value_missing_or_unrecognized_status_never_passes() {
    // 283-9: A newer session with status unknownFutureValue, missing status, or unrecognized status
    // alongside an older passing session within the interval must fail closed (never Pass).
    let older_pass = (fixed_time() - Duration::days(10)).to_rfc3339();
    let newer = (fixed_time() - Duration::days(2)).to_rfc3339();
    let settings =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);

    let mut empty = base_tenant_for_e8();
    empty.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({"value": []})),
    );
    let settings = settings.with_approved_backup_admins(&[BACKUP_ADMIN_1]);
    let results = run_e8(&empty, &settings).await;
    assert_eq!(
        results[0].failing_resources()[0].id,
        format!("principal/{BACKUP_ADMIN_2}")
    );
    assert_eq!(
        results[3].failing_resources()[0].id,
        "backup-workload/exchange"
    );
    assert_eq!(replay_e8(&results[3]).unwrap().outcome, Outcome::Failed);

    for (label, status_val, counts) in [
        (
            "unknownFutureValue null counts",
            json!("unknownFutureValue"),
            json!(null),
        ),
        (
            "unknownFutureValue zero failed",
            json!("unknownFutureValue"),
            json!({ "total": 5, "completed": 0, "failed": 0 }),
        ),
        ("missing status", json!(null), json!(null)),
        (
            "unrecognized status",
            json!("aborted"),
            json!({ "total": 5, "completed": 0, "failed": 0 }),
        ),
    ] {
        let mut fetch = base_tenant_for_e8();
        fetch.set(
            collect::backup_restore_sessions_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-older-ok",
                    "status": "completed",
                    "completedDateTime": older_pass,
                    "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
                },
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-newer-unknown",
                    "status": status_val,
                    "completedDateTime": newer,
                    "restoreSessionArtifactCount": counts
                }
            ] })),
        );
        let res = run_e8(&fetch, &settings).await;
        assert_eq!(
            res[3].outcome(),
            Outcome::InsufficientEvidence,
            "{label} must fail closed instead of passing"
        );
        assert_eq!(
            replay_e8(&res[3]).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label} replay must match"
        );
    }
}

#[tokio::test]
async fn restore_session_with_in_progress_or_mismatched_artifact_counts_never_passes() {
    // 283-10: A completed restore session must require total == completed > 0, failed == 0,
    // and inProgress absent or 0.
    let recent = (fixed_time() - Duration::days(5)).to_rfc3339();
    let settings =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);

    for (label, counts) in [
        (
            "inProgress artifacts remaining",
            json!({ "total": 10, "completed": 1, "inProgress": 9, "failed": 0 }),
        ),
        (
            "total null with completed positive",
            json!({ "total": null, "completed": 1, "failed": 0 }),
        ),
        (
            "completed less than total without inProgress",
            json!({ "total": 10, "completed": 9, "failed": 0 }),
        ),
        (
            "completed plus inProgress exceeds total",
            json!({ "total": 5, "completed": 5, "inProgress": 1, "failed": 0 }),
        ),
    ] {
        let mut fetch = base_tenant_for_e8();
        fetch.set(
            collect::backup_restore_sessions_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-incomplete",
                    "status": "completed",
                    "completedDateTime": recent,
                    "restoreSessionArtifactCount": counts
                }
            ] })),
        );
        let res = run_e8(&fetch, &settings).await;
        assert_eq!(
            res[3].outcome(),
            Outcome::InsufficientEvidence,
            "{label} must not pass"
        );
        assert_eq!(
            replay_e8(&res[3]).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{label} replay must match"
        );
    }
}

// ---------------------------------------------------------------------------
// 10. PR #283 Phase 2 coverage (283-9 wire header, 283-10..11 edges,
//     283-22..24, 283-34, Decision 2, Decision 9 / Q5)
// ---------------------------------------------------------------------------
