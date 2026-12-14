//! Test-first unit tests for Microsoft Entra ID Essential Eight rules, provider error-code
//! classification, checked arithmetic, normalization, and offline replay. No test calls Microsoft.

use chrono::{Duration, TimeZone, Utc};
use open_compliance_core::canonical_json::hex_lower;
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::{PRIYA, Recorded, config, tenant};
use crate::{
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, portable},
    entra::{
        auth::{AuthError, token_error_status},
        collect::{self, parse_iso8601_duration_days},
        constants::{
            BACKUP_CAPABLE_ROLES, ISM_1407_1501_DEVICE_ACTIVE_WINDOW_DAYS,
            ISM_1407_1501_SUPPORTED_OS_RELEASES, ISM_1511_MIN_RETENTION_DAYS,
            ISM_1515_RESTORE_TEST_INTERVAL_DAYS, backup_capable_role, normalize_observed_device_os,
            os_version_matches_allowed, valid_entra_os_currency_override_entry,
            valid_entra_os_override_entry, valid_supported_os_release,
        },
        essential_eight::{OS_RELEASE_CURRENCY_OVERRIDES, OS_SUPPORT_DATE_OVERRIDES},
        rules::{
            self, BACKUP_ROLE_ASSIGNMENT_CONTROLS, DEVICE_OS_RELEASE_CURRENCY,
            DEVICE_OS_VERSION_INVENTORY, DEVICE_OS_VERSION_INVENTORY_V1, EssentialEightSettings,
            HISTORICAL_JUDGES, HISTORICAL_RULES, JUDGES, M365_BACKUP_POLICIES,
            M365_BACKUP_RESTORE_SESSIONS, PARAMETERS, ReadState,
        },
        run,
        source::{
            Graph, PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, SourceError, classify, classify_response,
            list_all,
        },
    },
    test_settings::{Setting, State as SettingState, Value as SettingValue},
};

const M365_BACKUP_ADMIN: &str = "1707125e-0aa2-4d4d-8655-a7c786c76a25";
const ENTRA_BACKUP_ADMIN: &str = "b6a27b2b-f905-4b2e-81b5-0d90e0ef1fdb";
const ENTRA_BACKUP_READER: &str = "f42252d9-5400-4d7b-b9ef-cc582dbb8577";
const SHAREPOINT_ADMIN: &str = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const GLOBAL_READER: &str = "f2ef992c-3afb-46b9-b7cf-a126ee74c451";
const DIRECTORY_READERS: &str = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b";

const BACKUP_ADMIN_1: &str = "11111111-1111-4111-8111-000000000001";
const BACKUP_ADMIN_2: &str = "11111111-1111-4111-8111-000000000002";
const UNAUTHORIZED_USER: &str = "22222222-2222-4222-8222-000000000003";
const GROUP_BACKUP: &str = "33333333-3333-4333-8333-000000000004";

fn fixed_time() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

pub(super) fn replay_e8(check: &CheckResult) -> std::io::Result<portable::Verification> {
    let bundle = portable::export("northwind", check).unwrap();
    bundle.replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
}

/// Recomputes `bundle.check_id` after mutating `bundle.record` so tampering tests exercise the
/// rule's own `Judge` and invariant checks rather than failing on the outer SHA-256 address.
fn readdress(mut bundle: portable::Bundle, check_prefix: &str) -> portable::Bundle {
    use sha2::{Digest, Sha256};
    bundle.record.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!("{check_prefix}-{}", hex_lower(digest));
    bundle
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

#[test]
fn ism_unset_thresholds_have_no_invented_defaults() {
    assert_eq!(ISM_1407_1501_DEVICE_ACTIVE_WINDOW_DAYS, None);
    assert_eq!(ISM_1407_1501_SUPPORTED_OS_RELEASES, None);
    assert_eq!(ISM_1511_MIN_RETENTION_DAYS, None);
    assert_eq!(ISM_1515_RESTORE_TEST_INTERVAL_DAYS, None);
    assert_eq!(PARAMETERS[1].parameters.len(), 2);
    for rule in PARAMETERS {
        for param in rule.parameters {
            assert!(
                param.default.is_none(),
                "{}.{} must remain unset when ISM states no universal value",
                rule.rule_id,
                param.key
            );
        }
    }
    assert!(BACKUP_CAPABLE_ROLES.len() >= 7);
}

// ---------------------------------------------------------------------------
// 2. Provider error-code classification (401 != 403; unknown never grants)
// ---------------------------------------------------------------------------

#[test]
fn graph_error_classification_distinguishes_expired_token_missing_permission_and_unknown_codes() {
    // 401 is ALWAYS an authentication/token problem, NEVER a missing permission.
    assert_eq!(
        classify(StatusCode::UNAUTHORIZED),
        SourceError::Unauthorized
    );
    assert_eq!(
        SourceError::Unauthorized.reason(),
        CoverageReason::SourceUnavailable
    );
    assert_ne!(
        SourceError::Unauthorized.reason(),
        CoverageReason::MissingPermission
    );

    // 403 without a token-expiry code is a permission/licence refusal.
    assert_eq!(classify(StatusCode::FORBIDDEN), SourceError::Refused);
    assert_eq!(
        SourceError::Refused.reason(),
        CoverageReason::MissingPermission
    );

    // Documented expired/invalid token codes classify as Unauthorized even if returned on 403 or 400.
    for code in [
        "InvalidAuthenticationToken",
        "ExpiredAuthenticationToken",
        "TokenExpired",
        "Authentication_ExpiredToken",
        "LifetimeValidationFailed",
    ] {
        let body = json!({ "error": { "code": code, "message": "Access token has expired." } });
        assert_eq!(
            classify_response(StatusCode::UNAUTHORIZED, Some(&body)),
            SourceError::Unauthorized,
            "401 {code}"
        );
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&body)),
            SourceError::Unauthorized,
            "403 {code} must not be misclassified as missing permission"
        );
    }

    // Documented Graph permission refusal codes on 403 classify as Refused.
    for code in [
        "Authorization_RequestDenied",
        "AccessDenied",
        "Forbidden",
        "InsufficientPermissions",
        "AuthorizationFailed",
        "BackupRestoreForbidden",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&body)),
            SourceError::Refused,
            "403 {code}"
        );
    }

    // Unknown error codes on 403 default to Refused (failing closed as missing permission/licence),
    // while unknown error codes on 404 stay Unavailable and NEVER masquerade as NotFound.
    let unknown = json!({ "error": { "code": "CompletelyUnknownGraphCode_XYZ" } });
    assert_eq!(
        classify_response(StatusCode::FORBIDDEN, Some(&unknown)),
        SourceError::Refused
    );
    assert_eq!(
        classify_response(StatusCode::NOT_FOUND, Some(&unknown)),
        SourceError::Unavailable
    );
    assert_eq!(
        classify_response(StatusCode::INTERNAL_SERVER_ERROR, Some(&unknown)),
        SourceError::Unavailable
    );

    // Documented not-found codes on 404 classify as NotFound.
    for code in [
        "Request_ResourceNotFound",
        "ResourceNotFound",
        "ItemNotFound",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&body)),
            SourceError::NotFound,
            "404 {code}"
        );
    }

    // Token endpoint error classification distinguishes transient service errors from refused creds.
    assert_eq!(
        token_error_status(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": "invalid_client" }))
        ),
        Err(AuthError::Refused)
    );
    assert_eq!(
        token_error_status(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": "invalid_grant" }))
        ),
        Err(AuthError::Refused)
    );
    assert_eq!(
        token_error_status(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(&json!({ "error": "temporarily_unavailable" }))
        ),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_error_status(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": "temporarily_unavailable" }))
        ),
        Err(AuthError::Unavailable)
    );
}

// ---------------------------------------------------------------------------
// 3. Checked arithmetic & ISO 8601 duration parsing
// ---------------------------------------------------------------------------

#[test]
fn iso8601_duration_parser_uses_checked_arithmetic_and_rejects_ambiguous_or_overflowing_values() {
    assert_eq!(parse_iso8601_duration_days("P365D"), Some(365));
    assert_eq!(parse_iso8601_duration_days("P1Y"), Some(365));
    assert_eq!(parse_iso8601_duration_days("P4W"), Some(28));
    assert_eq!(parse_iso8601_duration_days("P1Y10D"), Some(375));
    assert_eq!(parse_iso8601_duration_days("PT48H"), Some(2));
    assert_eq!(parse_iso8601_duration_days("P0D"), Some(0));
    // Ambiguous month length (28..=31 days) must never guess 30 days.
    assert_eq!(parse_iso8601_duration_days("P12M"), None);
    assert_eq!(parse_iso8601_duration_days(""), None);
    assert_eq!(parse_iso8601_duration_days("-P30D"), None);
    assert_eq!(parse_iso8601_duration_days("365D"), None);
    // Overflow must return None, never panic or wrap.
    assert_eq!(parse_iso8601_duration_days("P999999999999999999999Y"), None);
    assert_eq!(parse_iso8601_duration_days("P18446744073709551615Y"), None);
}

// ---------------------------------------------------------------------------
// 4. Test 1: entra_backup_role_assignment_controls (6 controls: E8-RB)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn backup_role_assignment_controls_pass_fail_and_insufficient_evidence_fixtures() {
    let fetch = base_tenant_for_e8();

    // Insufficient evidence when approved_backup_admin_principals is unset.
    let unset = run_e8(&fetch, &EssentialEightSettings::defaults()).await;
    assert_eq!(
        unset[0].collection().rule.id,
        BACKUP_ROLE_ASSIGNMENT_CONTROLS.id
    );
    assert_eq!(unset[0].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&unset[0]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Pass when every active & eligible backup-role holder is in the normalized allowlist
    // (including uppercase + whitespace + duplicate inputs).
    let settings = EssentialEightSettings::defaults().with_approved_backup_admins(&[
        &format!("  {}  ", BACKUP_ADMIN_2.to_ascii_uppercase()),
        BACKUP_ADMIN_1,
        BACKUP_ADMIN_1,
    ]);
    let passed = run_e8(&fetch, &settings).await;
    assert_eq!(passed[0].outcome(), Outcome::Passed);
    assert_eq!(
        passed[0].collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(replay_e8(&passed[0]).unwrap().outcome, Outcome::Passed);

    // Fail when an unapproved principal holds a backup-access role (active, eligible, or via group).
    let mut with_unapproved = base_tenant_for_e8();
    with_unapproved.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(BACKUP_ADMIN_1, "user", "Nadia Backup", M365_BACKUP_ADMIN),
            assignment(GROUP_BACKUP, "group", "Backup Ops", SHAREPOINT_ADMIN)
        ] })),
    );
    with_unapproved.set(
        collect::members_url(GROUP_BACKUP),
        Ok(json!({ "value": [principal(UNAUTHORIZED_USER, "user", "Rogue Admin")] })),
    );
    let failed = run_e8(&with_unapproved, &settings).await;
    assert_eq!(failed[0].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&failed[0]).unwrap().outcome, Outcome::Failed);

    // Fail also catches Entra Backup Reader (read access to backups: ISM-1705/1706/1812/1813).
    let mut with_reader = base_tenant_for_e8();
    with_reader.set(
        collect::eligible_url(),
        Ok(json!({ "value": [
            assignment(UNAUTHORIZED_USER, "user", "Non-Backup Priv", ENTRA_BACKUP_READER)
        ] })),
    );
    let failed_reader = run_e8(&with_reader, &settings).await;
    assert_eq!(failed_reader[0].outcome(), Outcome::Failed);

    // Insufficient evidence when PIM eligibility is refused (403 -> missing permission + licence).
    let mut no_pim = base_tenant_for_e8();
    no_pim.refuse(collect::eligible_url());
    let ie_pim = run_e8(&no_pim, &settings).await;
    assert_eq!(ie_pim[0].outcome(), Outcome::InsufficientEvidence);
    assert!(
        ie_pim[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    assert!(
        ie_pim[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert_eq!(
        replay_e8(&ie_pim[0]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Expired token (401) is NOT misclassified as missing permission or out of licence.
    let mut expired = base_tenant_for_e8();
    expired.set(collect::eligible_url(), Err(SourceError::Unauthorized));
    let ie_expired = run_e8(&expired, &settings).await;
    assert_eq!(ie_expired[0].outcome(), Outcome::InsufficientEvidence);
    assert!(
        ie_expired[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(
        !ie_expired[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        !ie_expired[0]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Admin MFA rule also keeps 401 distinct from 403 permission/licence refusal.
    let cfg = config(&[PRIYA]);
    let snap = collect::snapshot(&expired, &cfg).await;
    let (admin_check, admin_ev) = rules::result(&snap, &cfg, fixed_time(), fixed_time());
    assert_eq!(admin_ev.eligible_assignments, ReadState::Unread);
    assert!(
        !admin_check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        !admin_check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Partial read that already observed an unapproved holder STILL fails (failure survives partial coverage).
    let mut partial_fail = base_tenant_for_e8();
    partial_fail.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(UNAUTHORIZED_USER, "user", "Rogue Admin", ENTRA_BACKUP_ADMIN)
        ] })),
    );
    partial_fail.refuse(collect::eligible_url());
    let failed_partial = run_e8(&partial_fail, &settings).await;
    assert_eq!(failed_partial[0].outcome(), Outcome::Failed);
    assert_eq!(
        failed_partial[0].collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        replay_e8(&failed_partial[0]).unwrap().outcome,
        Outcome::Failed
    );

    // Explicit "none" allowlist passes when zero backup-capable role holders exist, fails otherwise.
    let none_settings = EssentialEightSettings::defaults().with_no_approved_backup_admins();
    assert_eq!(
        run_e8(&fetch, &none_settings).await[0].outcome(),
        Outcome::Failed
    );
    let mut no_holders = base_tenant_for_e8();
    no_holders.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Reader", DIRECTORY_READERS)] })),
    );
    no_holders.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    let passed_none = run_e8(&no_holders, &none_settings).await;
    assert_eq!(passed_none[0].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed_none[0]).unwrap().outcome, Outcome::Passed);
}

#[tokio::test]
async fn refused_oauth_token_maps_to_source_unavailable_on_essential_eight_checks() {
    let cfg = config(&[PRIYA]);
    let settings = EssentialEightSettings::defaults()
        .with_approved_backup_admins(&[BACKUP_ADMIN_1])
        .with_active_device_window_days(30)
        .with_backup_policy_settings(&["exchange"], 180)
        .with_restore_session_settings(&["exchange"], 90);
    let results = run::unread_all(&cfg, &settings, AuthError::Refused);
    assert_eq!(results.additional.len(), 5);
    for check in &results.additional {
        let rule_id = check.collection().rule.id;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Unknown,
            "{rule_id}"
        );
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable),
            "{rule_id}"
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission),
            "{rule_id} must not report MissingPermission when OAuth token was refused"
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence),
            "{rule_id} must not report OutOfLicence when OAuth token was refused"
        );
        assert_eq!(
            replay_e8(check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{rule_id}"
        );
    }
}

// ---------------------------------------------------------------------------
// 5. Test 2: entra_device_os_version_inventory (2 controls: E8-PO)
// ---------------------------------------------------------------------------

#[test]
fn supported_os_release_validation_and_platform_normalization_are_canonical() {
    for valid in [
        "windows:10.0.26300",
        "Windows:10.0.26300.10075",
        "windows-server:10.0.26100",
        "macos:26",
        "macos:26.7",
        "ios:26",
        "ipados:26",
        "android:16",
        "linux:6.8",
        "linux:6.8.0",
    ] {
        assert!(valid_supported_os_release(valid), "expected valid: {valid}");
    }
    assert!(OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
        names: vec![
            "  Windows:10.0.26100=2027-10-12  ".into(),
            "Windows-Server:10.0.26100=2034-10-10".into(),
            "macos:26=2028-09-30".into(),
        ],
    }));
    assert!(!OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
        names: vec![
            "windows:10.0.26100=2027-10-12".into(),
            "WINDOWS:10.0.26100=2028-10-12".into(),
        ],
    }));
    assert!(OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
        names: vec![
            "  linux:6.8=previous  ".into(),
            "windows-server:10.0.17763=OLDER".into(),
        ],
    }));
    assert!(
        !OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
            names: vec!["linux:6.8=current".into()],
        })
    );

    for invalid in [
        "",
        "windows",
        "windows:",
        "windows:10.0.26300.",
        "windows:.10.0.26300",
        "windows: 10.0.26300",
        "windows :10.0.26300",
        "windows:10.0. 26300",
        "macos:026",
        "windows:10.0.026300",
        "windows:10.00.26300",
        "windows:10.0.26300.1.2",
        "windows:4294967296",
        "solaris:11",
    ] {
        assert!(
            !valid_supported_os_release(invalid),
            "expected invalid: {invalid}"
        );
        let date_entry = format!("{invalid}=2028-10-10");
        assert!(
            !valid_entra_os_override_entry(&date_entry),
            "expected invalid override: {date_entry}"
        );
        assert!(
            !OS_SUPPORT_DATE_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![date_entry],
            }),
            "Parameter::accepts must reject {invalid}"
        );
        let currency_entry = format!("{invalid}=previous");
        assert!(
            !valid_entra_os_currency_override_entry(&currency_entry),
            "expected invalid currency override: {currency_entry}"
        );
        assert!(
            !OS_RELEASE_CURRENCY_OVERRIDES.accepts(&SettingValue::Names {
                names: vec![currency_entry],
            }),
            "Parameter::accepts must reject {invalid}"
        );
    }

    assert_eq!(
        normalize_observed_device_os(Some("Windows"), Some("10.0.26100.9974")),
        Some("windows:10.0.26100.9974".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("WindowsServer"), Some("10.0.26100.33828")),
        Some("windows-server:10.0.26100.33828".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("Windows Server"), Some("10.0.26100.33828")),
        Some("windows-server:10.0.26100.33828".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("macOS"), Some("26.7.3")),
        Some("macos:26.7.3".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("iPadOS"), Some("26.1")),
        Some("ipados:26.1".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("AndroidEnterprise"), Some("16.0")),
        Some("android:16.0".to_owned())
    );
    assert_eq!(
        normalize_observed_device_os(Some("Linux"), Some("6.8.0")),
        Some("linux:6.8.0".to_owned())
    );
    assert_eq!(normalize_observed_device_os(Some("Windows"), None), None);
    assert_eq!(
        normalize_observed_device_os(Some("Windows"), Some("abc")),
        None
    );

    assert!(os_version_matches_allowed(
        "windows:10.0.26300.10075",
        "windows:10.0.26300"
    ));
    assert!(!os_version_matches_allowed(
        "windows:10.0.26100.9974",
        "windows-server:10.0.26100"
    ));
    assert!(os_version_matches_allowed(
        "windows-server:10.0.26100.33828",
        "windows-server:10.0.26100"
    ));
    assert!(os_version_matches_allowed("macos:26.7.3", "macos:26"));
    assert!(!os_version_matches_allowed("macos:260.1", "macos:26"));
    assert!(!os_version_matches_allowed("macos:26", "macos:26.7"));
}

#[tokio::test]
async fn device_os_version_inventory_pass_fail_and_insufficient_evidence_fixtures() {
    let fetch = base_tenant_for_e8();
    let macos_override = &["  MACOS:26=2028-09-30 "];

    // Insufficient evidence when active_device_window_days is unset, even if overrides are set.
    let unset = run_e8(&fetch, &EssentialEightSettings::defaults()).await;
    assert_eq!(
        unset[1].collection().rule.id,
        DEVICE_OS_VERSION_INVENTORY.id
    );
    assert_eq!(unset[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&unset[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let overrides_only =
        EssentialEightSettings::defaults().with_os_support_date_overrides(macos_override);
    let ie_no_window = run_e8(&fetch, &overrides_only).await;
    assert_eq!(ie_no_window[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_no_window[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Without a macOS override, base_tenant_for_e8 (Windows 11 26H2 + macOS 26) returns
    // InsufficientEvidence on ISM-1501 (Apple publishes no fixed EOS date) while passing ISM-1407.
    let window_only = EssentialEightSettings::defaults().with_active_device_window_days(30);
    let ie_no_macos_eos = run_e8(&fetch, &window_only).await;
    assert_eq!(ie_no_macos_eos[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_no_macos_eos[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(ie_no_macos_eos[4].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&ie_no_macos_eos[4]).unwrap().outcome,
        Outcome::Passed
    );

    // Pass when all enabled active devices are vendor-supported via shipped catalog or overrides
    // (disabled EOL device excluded).
    let settings = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(macos_override);
    let passed = run_e8(&fetch, &settings).await;
    assert_eq!(passed[1].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed[1]).unwrap().outcome, Outcome::Passed);

    // Hybrid "WindowsServer" build 26100 (Windows Server 2025, EOS 2034-10-10) passes via shipped
    // catalog, whereas client "Windows" build 26100 (Windows 11 24H2 Home/Pro, EOS 2026-10-13)
    // fails on 2026-12-06 unless an Enterprise/Education override is configured.
    let recent = (fixed_time() - Duration::days(2)).to_rfc3339();
    let mut hybrid_server = base_tenant_for_e8();
    hybrid_server.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-srv", "dc01", Some("WindowsServer"), Some("10.0.26100.33828"), Some(true), Some(&recent))
        ] })),
    );
    let srv_passed = run_e8(&hybrid_server, &window_only).await;
    assert_eq!(srv_passed[1].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&srv_passed[1]).unwrap().outcome, Outcome::Passed);

    let mut client_26100 = base_tenant_for_e8();
    client_26100.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-24h2", "win11-24h2", Some("Windows"), Some("10.0.26100.9974"), Some(true), Some(&recent))
        ] })),
    );
    let client_failed = run_e8(&client_26100, &window_only).await;
    assert_eq!(client_failed[1].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&client_failed[1]).unwrap().outcome,
        Outcome::Failed
    );
    let enterprise_override = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["windows:10.0.26100=2027-10-12"]);
    let client_enterprise_passed = run_e8(&client_26100, &enterprise_override).await;
    assert_eq!(client_enterprise_passed[1].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&client_enterprise_passed[1]).unwrap().outcome,
        Outcome::Passed
    );

    // Fail when an active enabled device runs a vendor-unsupported OS (Windows 10 22H2).
    let mut eol_device = base_tenant_for_e8();
    eol_device.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "win11-26h2", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d2", "eol-win10", Some("Windows"), Some("10.0.19045.5011"), Some(true), Some(&recent))
        ] })),
    );
    let failed = run_e8(&eol_device, &settings).await;
    assert_eq!(failed[1].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&failed[1]).unwrap().outcome, Outcome::Failed);

    // Insufficient evidence when an enabled device has stale sign-in, future sign-in,
    // accountEnabled: null, null OS version, or a platform without configured releases.
    let stale = (fixed_time() - Duration::days(60)).to_rfc3339();
    let mut stale_device = base_tenant_for_e8();
    stale_device.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "stale-laptop", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&stale))
        ] })),
    );
    let ie_stale = run_e8(&stale_device, &settings).await;
    assert_eq!(ie_stale[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_stale[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let future = (fixed_time() + Duration::hours(2)).to_rfc3339();
    let mut future_sign_in = base_tenant_for_e8();
    future_sign_in.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "win11-26h2", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d-future", "clock-skew", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&future))
        ] })),
    );
    let ie_future = run_e8(&future_sign_in, &settings).await;
    assert_eq!(ie_future[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_future[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let mut null_enabled = base_tenant_for_e8();
    null_enabled.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "win11-26h2", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d-null-enabled", "unknown-state", Some("Windows"), Some("10.0.19045.5011"), None, Some(&recent))
        ] })),
    );
    let ie_null_enabled = run_e8(&null_enabled, &settings).await;
    assert_eq!(ie_null_enabled[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_null_enabled[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let mut null_ver = base_tenant_for_e8();
    null_ver.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d1", "no-ver", Some("Windows"), None, Some(true), Some(&recent))
        ] })),
    );
    assert_eq!(
        run_e8(&null_ver, &settings).await[1].outcome(),
        Outcome::InsufficientEvidence
    );

    // Missing Device.Read.All (403) degrades cleanly to insufficient evidence.
    let mut no_perm = base_tenant_for_e8();
    no_perm.refuse(collect::devices_url());
    let ie_perm = run_e8(&no_perm, &settings).await;
    assert_eq!(ie_perm[1].outcome(), Outcome::InsufficientEvidence);
    assert!(
        ie_perm[1]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Unmapped platform (generic Linux kernel version) yields IE until overridden, then PASS.
    let mut linux = base_tenant_for_e8();
    linux.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-lin", "linux-ws", Some("Linux"), Some("6.8.0"), Some(true), Some(&recent))
        ] })),
    );
    assert_eq!(
        run_e8(&linux, &settings).await[1].outcome(),
        Outcome::InsufficientEvidence
    );
    let with_linux = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["linux:6.8=2029-05-31"]);
    let linux_passed = run_e8(&linux, &with_linux).await;
    assert_eq!(linux_passed[1].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&linux_passed[1]).unwrap().outcome,
        Outcome::Passed
    );

    // Partial pagination read that already saw an unsupported device STILL fails.
    let next_devices = format!("{}&$skiptoken=page2", collect::devices_url());
    let mut partial_eol = base_tenant_for_e8();
    partial_eol.set(
        collect::devices_url(),
        Ok(json!({
            "value": [device_json("d-eol", "old-win10", Some("Windows"), Some("10.0.19045.5011"), Some(true), Some(&recent))],
            "@odata.nextLink": next_devices
        })),
    );
    partial_eol.set(next_devices, Err(SourceError::RateLimited));
    let failed_partial = run_e8(&partial_eol, &settings).await;
    assert_eq!(failed_partial[1].outcome(), Outcome::Failed);
    assert_eq!(
        failed_partial[1].collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        replay_e8(&failed_partial[1]).unwrap().outcome,
        Outcome::Failed
    );
}

// ---------------------------------------------------------------------------
// 6. Test 3: entra_m365_backup_policies (1 control: E8-RB ISM-1511)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn m365_backup_policies_pass_fail_and_insufficient_evidence_fixtures() {
    let fetch = base_tenant_for_e8();

    // Insufficient evidence when required_workloads / minimum_retention_days are unset.
    let unset = run_e8(&fetch, &EssentialEightSettings::defaults()).await;
    assert_eq!(unset[2].collection().rule.id, M365_BACKUP_POLICIES.id);
    assert_eq!(unset[2].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&unset[2]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Pass when service is enabled and every required workload has an active policy >= 180 days.
    let settings = EssentialEightSettings::defaults()
        .with_backup_policy_settings(&["  Exchange ", "SHAREPOINT", "onedrive", "exchange"], 180);
    let passed = run_e8(&fetch, &settings).await;
    assert_eq!(passed[2].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed[2]).unwrap().outcome, Outcome::Passed);
    for workload in ["exchange", "sharepoint", "onedrive"] {
        assert!(
            passed[2]
                .observations()
                .iter()
                .any(|o| o.key == format!("workload-policy:{workload}")),
            "expected per-workload policy observation for {workload}"
        );
    }

    // Fail when retention is shorter than operator minimum (OneDrive has P180D < 365).
    let strict = EssentialEightSettings::defaults()
        .with_backup_policy_settings(&["exchange", "sharepoint", "onedrive"], 365);
    let failed_retention = run_e8(&fetch, &strict).await;
    assert_eq!(failed_retention[2].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_retention[2]).unwrap().outcome,
        Outcome::Failed
    );

    // Mixed active policies on the same workload: a compliant policy (P365D) MUST NOT hide
    // a second active policy with short retention (P14D < 180) -> Failed.
    let exch_only =
        EssentialEightSettings::defaults().with_backup_policy_settings(&["exchange"], 180);
    let mut mixed_short = base_tenant_for_e8();
    mixed_short.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-long",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-short",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P14D" }]
            }
        ] })),
    );
    let failed_mixed = run_e8(&mixed_short, &exch_only).await;
    assert_eq!(failed_mixed[2].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_mixed[2]).unwrap().outcome,
        Outcome::Failed
    );

    // Mixed active policies on the same workload: a compliant policy (P365D) MUST NOT hide
    // a second active policy with unparseable retention (P12M) -> InsufficientEvidence.
    let mut mixed_unparseable = base_tenant_for_e8();
    mixed_unparseable.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-long",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-month",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P12M" }]
            }
        ] })),
    );
    let ie_mixed = run_e8(&mixed_unparseable, &exch_only).await;
    assert_eq!(ie_mixed[2].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_mixed[2]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Policy missing @odata.type is rejected as a listing error (SourceUnavailable -> IE).
    let mut missing_odata = base_tenant_for_e8();
    missing_odata.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "id": "pol-no-type",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let ie_missing_type = run_e8(&missing_odata, &exch_only).await;
    assert_eq!(ie_missing_type[2].outcome(), Outcome::InsufficientEvidence);
    assert!(
        ie_missing_type[2]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Fail when Microsoft 365 Backup service is explicitly disabled while workloads are required.
    let mut disabled = base_tenant_for_e8();
    disabled.set(
        collect::backup_restore_root_url(),
        Ok(json!({ "serviceStatus": { "status": "disabled" } })),
    );
    let failed_disabled = run_e8(&disabled, &settings).await;
    assert_eq!(failed_disabled[2].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_disabled[2]).unwrap().outcome,
        Outcome::Failed
    );

    // Ambiguous ISO 8601 month duration ("P12M") yields InsufficientEvidence rather than guessing.
    let mut ambiguous_period = base_tenant_for_e8();
    ambiguous_period.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-month",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P12M" }]
            }
        ] })),
    );
    assert_eq!(
        run_e8(&ambiguous_period, &exch_only).await[2].outcome(),
        Outcome::InsufficientEvidence
    );

    // Clean degradation: 403 (standard non-Backup-Controller app) and 404 (unconfigured) return
    // InsufficientEvidence without breaking Admin MFA or backup role checks.
    for err in [
        SourceError::Refused,
        SourceError::NotFound,
        SourceError::Unauthorized,
    ] {
        let mut degraded = base_tenant_for_e8();
        degraded.set(collect::backup_restore_root_url(), Err(err));
        degraded.set(collect::backup_protection_policies_url(), Err(err));
        degraded.set(collect::backup_restore_sessions_url(), Err(err));

        let cfg = config(&[PRIYA]);
        let snapshot = collect::snapshot(&degraded, &cfg).await;
        let full_settings = settings
            .clone()
            .with_approved_backup_admins(&[BACKUP_ADMIN_1, BACKUP_ADMIN_2])
            .with_active_device_window_days(30)
            .with_os_support_date_overrides(&["macos:26=2028-09-30"])
            .with_restore_session_settings(&["exchange"], 90);
        let results = rules::essential_eight_results(
            &snapshot,
            &cfg,
            &full_settings,
            fixed_time(),
            fixed_time(),
        );
        // Backup role controls and device inventory still PASS unaffected!
        assert_eq!(results[0].outcome(), Outcome::Passed, "{err:?}");
        assert_eq!(results[1].outcome(), Outcome::Passed, "{err:?}");
        // Both M365 Backup tests degrade cleanly to InsufficientEvidence.
        assert_eq!(
            results[2].outcome(),
            Outcome::InsufficientEvidence,
            "{err:?}"
        );
        assert_eq!(
            results[3].outcome(),
            Outcome::InsufficientEvidence,
            "{err:?}"
        );
        if err == SourceError::Unauthorized {
            assert!(
                !results[2]
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::MissingPermission)
            );
            assert!(
                !results[3]
                    .collection()
                    .coverage
                    .reasons()
                    .contains(&CoverageReason::MissingPermission)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Test 4: entra_m365_backup_restore_sessions (1 control: E8-RB ISM-1515)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn m365_backup_restore_sessions_pass_fail_and_insufficient_evidence_fixtures() {
    let fetch = base_tenant_for_e8();

    // Insufficient evidence when settings are unset.
    let unset = run_e8(&fetch, &EssentialEightSettings::defaults()).await;
    assert_eq!(
        unset[3].collection().rule.id,
        M365_BACKUP_RESTORE_SESSIONS.id
    );
    assert_eq!(unset[3].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&unset[3]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Pass when every required workload completed a restore session within 90 days with 0 failures.
    let settings = EssentialEightSettings::defaults()
        .with_restore_session_settings(&["exchange", "sharepoint", "onedrive"], 90);
    let passed = run_e8(&fetch, &settings).await;
    assert_eq!(passed[3].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed[3]).unwrap().outcome, Outcome::Passed);
    for workload in ["exchange", "sharepoint", "onedrive"] {
        assert!(
            passed[3]
                .observations()
                .iter()
                .any(|o| o.key == format!("workload-restore:{workload}")),
            "expected per-workload restore observation for {workload}"
        );
    }

    // Fail when a restore session within the interval had failed artifacts.
    let recent = (fixed_time() - Duration::days(5)).to_rfc3339();
    let mut failed_artifacts = base_tenant_for_e8();
    failed_artifacts.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-fail",
                "status": "completedWithError",
                "completedDateTime": recent,
                "restoreSessionArtifactCount": { "total": 5, "completed": 4, "failed": 1 }
            }
        ] })),
    );
    let failed = run_e8(&failed_artifacts, &settings).await;
    assert_eq!(failed[3].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&failed[3]).unwrap().outcome, Outcome::Failed);

    // Fail when no restore session occurred within the configured interval (5 days < 10 days ago).
    let tight = EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 5);
    let failed_stale = run_e8(&fetch, &tight).await;
    assert_eq!(failed_stale[3].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_stale[3]).unwrap().outcome,
        Outcome::Failed
    );

    // Corrupt artifact count (completed + failed > total, or u64 overflow) degrades to
    // InsufficientEvidence and never overflows or falsely passes.
    let mut corrupt = base_tenant_for_e8();
    corrupt.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-corrupt",
                "status": "completed",
                "completedDateTime": recent,
                "restoreSessionArtifactCount": {
                    "total": 5,
                    "completed": u64::MAX,
                    "failed": 1
                }
            }
        ] })),
    );
    let one_workload =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);
    let ie_corrupt = run_e8(&corrupt, &one_workload).await;
    assert_eq!(ie_corrupt[3].outcome(), Outcome::InsufficientEvidence);

    // Partial artifact count corruption (completed > total with failed: null, or failed > total
    // with completed: null) MUST also degrade to InsufficientEvidence.
    for counts in [
        json!({ "total": 5, "completed": 6, "failed": null }),
        json!({ "total": 5, "completed": null, "failed": 6 }),
    ] {
        let mut partial_corrupt = base_tenant_for_e8();
        partial_corrupt.set(
            collect::backup_restore_sessions_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-ok",
                    "status": "completed",
                    "completedDateTime": recent,
                    "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
                },
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-partial-corrupt",
                    "status": "completed",
                    "completedDateTime": recent,
                    "restoreSessionArtifactCount": counts
                }
            ] })),
        );
        let ie_partial = run_e8(&partial_corrupt, &one_workload).await;
        assert_eq!(ie_partial[3].outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            replay_e8(&ie_partial[3]).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // Failed or completed sessions with completedDateTime: null MUST NOT be silently dropped;
    // they increment unparseable and degrade the workload to InsufficientEvidence.
    for (status, counts) in [
        ("failed", json!({ "total": 5, "completed": 0, "failed": 5 })),
        (
            "completedWithError",
            json!({ "total": 5, "completed": 4, "failed": 1 }),
        ),
        (
            "completed",
            json!({ "total": 5, "completed": 5, "failed": 0 }),
        ),
    ] {
        let mut missing_completed_at = base_tenant_for_e8();
        missing_completed_at.set(
            collect::backup_restore_sessions_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-ok",
                    "status": "completed",
                    "completedDateTime": recent,
                    "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
                },
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-null-time",
                    "status": status,
                    "completedDateTime": null,
                    "restoreSessionArtifactCount": counts
                }
            ] })),
        );
        let ie_null_time = run_e8(&missing_completed_at, &one_workload).await;
        assert_eq!(
            ie_null_time[3].outcome(),
            Outcome::InsufficientEvidence,
            "status={status} with null completedDateTime must not be dropped"
        );
        assert_eq!(
            replay_e8(&ie_null_time[3]).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }

    // Disabled M365 Backup service (not in use) degrades to InsufficientEvidence for restore test.
    let mut not_in_use = base_tenant_for_e8();
    not_in_use.set(
        collect::backup_restore_root_url(),
        Ok(json!({ "serviceStatus": { "status": "disabled" } })),
    );
    assert_eq!(
        run_e8(&not_in_use, &settings).await[3].outcome(),
        Outcome::InsufficientEvidence
    );
}

// ---------------------------------------------------------------------------
// 8. Replay tampering, impossible counts, and setting normalization checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replay_refuses_tampered_outcomes_impossible_counts_and_unnormalized_settings() {
    let fetch = base_tenant_for_e8();
    let settings = EssentialEightSettings::defaults()
        .with_approved_backup_admins(&[BACKUP_ADMIN_1, BACKUP_ADMIN_2])
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["macos:26=2028-09-30"])
        .with_backup_policy_settings(&["exchange"], 180)
        .with_restore_session_settings(&["exchange"], 90);
    let checks = run_e8(&fetch, &settings).await;

    // Tampered impossible count on device inventory (disabled + active > total_devices) is rejected
    // by the Judge itself (even after recomputing the record-addressed check ID).
    let mut bundle = portable::export("northwind", &checks[1]).unwrap();
    bundle.record["judged"]["totalDevices"] = json!(0);
    let bundle = readdress(bundle, DEVICE_OS_VERSION_INVENTORY.check_prefix);
    assert!(
        bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered future active sign-in timestamp on device inventory is rejected by the Judge.
    let mut future_bundle = portable::export("northwind", &checks[1]).unwrap();
    future_bundle.record["judged"]["newestActiveSignIn"] =
        json!((fixed_time() + Duration::seconds(1)).to_rfc3339());
    let future_bundle = readdress(future_bundle, DEVICE_OS_VERSION_INVENTORY.check_prefix);
    assert!(
        future_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered support_date_overrides on a Passed device OS bundle is caught by Judge re-evaluation!
    let mut os_setting_bundle = portable::export("northwind", &checks[1]).unwrap();
    os_setting_bundle.record["settings"][1]["value"] = json!({
        "kind": "names",
        "names": ["macos:26=2026-01-01"]
    });
    let os_setting_bundle = readdress(os_setting_bundle, DEVICE_OS_VERSION_INVENTORY.check_prefix);
    assert!(
        os_setting_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered release_currency_overrides on a Passed ISM-1407 bundle is caught by Judge re-evaluation!
    let mut currency_setting_bundle = portable::export("northwind", &checks[4]).unwrap();
    currency_setting_bundle.record["settings"][1] = json!({
        "key": OS_RELEASE_CURRENCY_OVERRIDES.key,
        "label": OS_RELEASE_CURRENCY_OVERRIDES.label,
        "state": "operator",
        "value": {
            "kind": "names",
            "names": ["macos:26=older"]
        }
    });
    let currency_setting_bundle = readdress(
        currency_setting_bundle,
        DEVICE_OS_RELEASE_CURRENCY.check_prefix,
    );
    assert!(
        currency_setting_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered outcome contradicting the judged inputs is rejected by the Judge.
    let mut outcome_bundle = portable::export("northwind", &checks[0]).unwrap();
    outcome_bundle.record["outcome"] = json!("failed");
    let outcome_bundle = readdress(outcome_bundle, BACKUP_ROLE_ASSIGNMENT_CONTROLS.check_prefix);
    assert!(
        outcome_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered unnormalized setting (uppercase GUID in approved_backup_admin_principals) is rejected.
    let mut role_bundle = portable::export("northwind", &checks[0]).unwrap();
    role_bundle.record["settings"] = serde_json::to_value(vec![Setting {
        key: "approved_backup_admin_principals".into(),
        label: PARAMETERS[0].parameters[0].label.into(),
        state: SettingState::Operator {
            value: SettingValue::Names {
                names: vec![BACKUP_ADMIN_1.to_ascii_uppercase()],
            },
        },
    }])
    .unwrap();
    let role_bundle = readdress(role_bundle, BACKUP_ROLE_ASSIGNMENT_CONTROLS.check_prefix);
    assert!(
        role_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered label on setting is rejected.
    let mut label_bundle = portable::export("northwind", &checks[0]).unwrap();
    label_bundle.record["settings"][0]["label"] = json!("Wrong label");
    let label_bundle = readdress(label_bundle, BACKUP_ROLE_ASSIGNMENT_CONTROLS.check_prefix);
    assert!(
        label_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // Tampered impossible restore session count (total_sessions < recorded outcomes) is rejected.
    let mut restore_bundle = portable::export("northwind", &checks[3]).unwrap();
    restore_bundle.record["judged"]["totalSessions"] = json!(0);
    let restore_bundle = readdress(restore_bundle, M365_BACKUP_RESTORE_SESSIONS.check_prefix);
    assert!(
        restore_bundle
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// 9. PR #283 P1 & export-size regression tests (283-8..11, 283-1, 283-25)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn graph_403_licence_and_permission_codes_classify_as_refused() {
    // 283-8: Real Microsoft Graph 403 licence/permission codes must classify as Refused, not Unavailable.
    for code in [
        "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
        "AadPremiumLicenseRequired",
        "ErrorAccessDenied",
        "TenantNotEnabledForBackupRestore",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&body)),
            SourceError::Refused,
            "HTTP 403 {code} must classify as SourceError::Refused"
        );
    }

    // Token-expiry and rate-limit codes on 403 remain distinct from Refused.
    assert_eq!(
        classify_response(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "InvalidAuthenticationToken" } }))
        ),
        SourceError::Unauthorized
    );
    assert_eq!(
        classify_response(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "TooManyRequests" } }))
        ),
        SourceError::RateLimited
    );

    // End-to-end: Admin MFA registration endpoint returning 403 NonPremiumTenant surfaces Refused + OutOfLicence.
    let non_premium = classify_response(
        StatusCode::FORBIDDEN,
        Some(
            &json!({ "error": { "code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant" } }),
        ),
    );
    let mut fetch = base_tenant_for_e8();
    fetch.set(collect::registration_url(PRIYA), Err(non_premium));
    let cfg = config(&[PRIYA]);
    let snap = collect::snapshot(&fetch, &cfg).await;
    let (admin_check, admin_ev) = rules::result(&snap, &cfg, fixed_time(), fixed_time());
    assert_eq!(admin_ev.registration_details, ReadState::Refused);
    assert!(
        admin_check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        admin_check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // End-to-end: Essential Eight M365 Backup 403 ErrorAccessDenied surfaces MissingPermission + OutOfLicence.
    let access_denied = classify_response(
        StatusCode::FORBIDDEN,
        Some(&json!({ "error": { "code": "ErrorAccessDenied" } })),
    );
    let mut backup_denied = base_tenant_for_e8();
    backup_denied.set(
        collect::backup_protection_policies_url(),
        Err(access_denied),
    );
    let settings =
        EssentialEightSettings::defaults().with_backup_policy_settings(&["exchange"], 180);
    let res = run_e8(&backup_denied, &settings).await;
    assert_eq!(res[2].outcome(), Outcome::InsufficientEvidence);
    assert!(
        res[2]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        res[2]
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[tokio::test]
async fn restore_session_unknown_future_value_missing_or_unrecognized_status_never_passes() {
    // 283-9: A newer session with status unknownFutureValue, missing status, or unrecognized status
    // alongside an older passing session within the interval must fail closed (never Pass).
    let older_pass = (fixed_time() - Duration::days(10)).to_rfc3339();
    let newer = (fixed_time() - Duration::days(2)).to_rfc3339();
    let settings =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);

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

#[tokio::test]
async fn m365_backup_policies_surfaces_active_with_errors_as_failed_and_non_final_or_unknown_as_insufficient()
 {
    // 283-11: activeWithErrors must fail even alongside an active policy; updating /
    // unknownFutureValue / missing status / unrecognized @odata.type must yield InsufficientEvidence.
    let settings =
        EssentialEightSettings::defaults().with_backup_policy_settings(&["exchange"], 180);

    // 1. active + activeWithErrors on Exchange -> Failed (never Passed).
    let mut with_errors = base_tenant_for_e8();
    with_errors.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-ok",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-err",
                "status": "activeWithErrors",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let failed = run_e8(&with_errors, &settings).await;
    assert_eq!(failed[2].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&failed[2]).unwrap().outcome, Outcome::Failed);

    // 2. Only updating / unknownFutureValue / missing / unrecognized status -> InsufficientEvidence (not Failed).
    for status_val in [
        json!("updating"),
        json!("unknownFutureValue"),
        json!(null),
        json!("suspended"),
    ] {
        let mut non_final = base_tenant_for_e8();
        non_final.set(
            collect::backup_protection_policies_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                    "id": "pol-nonfinal",
                    "status": status_val.clone(),
                    "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
                }
            ] })),
        );
        let ie = run_e8(&non_final, &settings).await;
        assert_eq!(
            ie[2].outcome(),
            Outcome::InsufficientEvidence,
            "status={status_val} must yield InsufficientEvidence"
        );
        assert_eq!(
            replay_e8(&ie[2]).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "status={status_val} replay must match"
        );
    }

    // 3. Unrecognized @odata.type alongside a compliant Exchange policy -> InsufficientEvidence (not Passed).
    let mut unknown_plus_ok = base_tenant_for_e8();
    unknown_plus_ok.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-ok",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.customProtectionPolicy",
                "id": "pol-unknown",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let ie_unknown_plus_ok = run_e8(&unknown_plus_ok, &settings).await;
    assert_eq!(
        ie_unknown_plus_ok[2].outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        replay_e8(&ie_unknown_plus_ok[2]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Only unrecognized @odata.type -> InsufficientEvidence (not Failed).
    let mut unknown_only = base_tenant_for_e8();
    unknown_only.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.customProtectionPolicy",
                "id": "pol-unknown",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let ie_unknown_only = run_e8(&unknown_only, &settings).await;
    assert_eq!(ie_unknown_only[2].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_unknown_only[2]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn entra_large_device_and_holder_fleets_stay_within_portable_export_limit_and_replay() {
    // 283-25: Large fleets of noncompliant devices and unauthorized holders must trim observations
    // with portable::fits so the export stays <= MAX_BYTES (64 KiB) and passes verify_judged.
    let recent = (fixed_time() - Duration::days(2)).to_rfc3339();
    let devices: Vec<Value> = (0_u32..500)
        .map(|i| {
            device_json(
                &format!("d-{i:04}"),
                &format!("eol-workstation-{i:04}"),
                Some("Windows"),
                Some("10.0.19045.5011"),
                Some(true),
                Some(&recent),
            )
        })
        .collect();
    let holders: Vec<Value> = (0_u32..500)
        .map(|i| {
            let id = format!("22222222-2222-4222-8222-{i:012x}");
            assignment(&id, "user", &format!("Rogue Holder {i}"), M365_BACKUP_ADMIN)
        })
        .collect();

    let mut fetch = base_tenant_for_e8();
    fetch.set(collect::devices_url(), Ok(json!({ "value": devices })));
    fetch.set(collect::active_url(), Ok(json!({ "value": holders })));
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));

    let settings = EssentialEightSettings::defaults()
        .with_approved_backup_admins(&[BACKUP_ADMIN_1])
        .with_active_device_window_days(30);
    let results = run_e8(&fetch, &settings).await;

    for (idx, label) in [
        (0, "backup-roles"),
        (1, "device-os"),
        (4, "device-os-currency"),
    ] {
        let check = &results[idx];
        assert_eq!(check.outcome(), Outcome::Failed, "{label}");
        assert!(
            portable::fits("northwind", check),
            "{label} export must fit within portable::MAX_BYTES"
        );
        let bundle = portable::export("northwind", check).unwrap();
        let bytes = serde_json::to_vec(&bundle).unwrap();
        assert!(
            bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES,
            "{label} serialized export {} exceeds MAX_BYTES",
            bytes.len()
        );
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        let verified = portable::verify_judged(
            bytes.as_slice(),
            &digest,
            rules::ESSENTIAL_EIGHT_RULES,
            &JUDGES,
        )
        .expect("large Entra export must pass portable::verify_judged");
        assert_eq!(verified.outcome, Outcome::Failed, "{label}");
    }
}

#[tokio::test]
async fn entra_duplicate_device_ids_produce_unique_observation_keys() {
    // 283-1: Duplicate device IDs returned by Graph pagination must never emit duplicate observation keys.
    let recent = (fixed_time() - Duration::days(2)).to_rfc3339();
    let mut fetch = base_tenant_for_e8();
    fetch.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-dup", "laptop-a", Some("Windows"), Some("10.0.19045.5011"), Some(true), Some(&recent)),
            device_json("d-dup", "laptop-b", Some("Windows"), Some("10.0.19045.5011"), Some(true), Some(&recent))
        ] })),
    );
    let settings = EssentialEightSettings::defaults().with_active_device_window_days(30);
    let results = run_e8(&fetch, &settings).await;
    let keys: std::collections::BTreeSet<&str> = results[1]
        .observations()
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert_eq!(
        keys.len(),
        results[1].observations().len(),
        "observation keys must be unique within check"
    );
}

// ---------------------------------------------------------------------------
// 10. PR #283 Phase 2 coverage (283-9 wire header, 283-10..11 edges,
//     283-22..24, 283-34, Decision 2, Decision 9 / Q5)
// ---------------------------------------------------------------------------

#[test]
fn graph_sends_prefer_include_unknown_enum_members_on_backup_restore_routes_and_next_links() {
    let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());

    for url in [
        collect::backup_restore_root_url(),
        collect::backup_protection_policies_url(),
        collect::backup_restore_sessions_url(),
        format!(
            "{}?$skiptoken=page2",
            collect::backup_protection_policies_url()
        ),
        format!(
            "{}?$skiptoken=page2",
            collect::backup_restore_sessions_url()
        ),
    ] {
        let req = graph.build_request(&url).expect("valid Graph backup URL");
        assert_eq!(
            req.headers()
                .get("prefer")
                .and_then(|value| value.to_str().ok()),
            Some(PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS),
            "expected Prefer: include-unknown-enum-members on {url}"
        );
        assert_eq!(
            req.headers()
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer synthetic-test-token")
        );
    }

    for url in [
        collect::devices_url(),
        collect::roles_url(),
        format!(
            "{}/solutions/backupRestoreOther",
            crate::entra::source::GRAPH
        ),
    ] {
        let req = graph.build_request(&url).expect("valid Graph URL");
        assert!(
            req.headers().get("prefer").is_none(),
            "non-backup URL {url} must not send Prefer header"
        );
    }

    assert_eq!(
        graph
            .build_request("https://evil.example/v1.0/solutions/backupRestore")
            .unwrap_err(),
        SourceError::Unavailable
    );
}

#[tokio::test]
async fn restore_session_with_zero_in_progress_passes_and_corrupt_in_progress_fails_closed() {
    let recent = (fixed_time() - Duration::days(5)).to_rfc3339();
    let settings =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);

    // Explicit inProgress: 0 with total == completed > 0 and failed == 0 passes cleanly.
    let mut ok_zero_in_progress = base_tenant_for_e8();
    ok_zero_in_progress.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-ok",
                "status": "completed",
                "completedDateTime": recent,
                "restoreSessionArtifactCount": {
                    "total": 5,
                    "completed": 5,
                    "inProgress": 0,
                    "failed": 0
                }
            }
        ] })),
    );
    let passed = run_e8(&ok_zero_in_progress, &settings).await;
    assert_eq!(passed[3].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed[3]).unwrap().outcome, Outcome::Passed);

    // Zero-artifact completed session or corrupt inProgress field fails closed.
    for counts in [
        json!({ "total": 0, "completed": 0, "inProgress": 0, "failed": 0 }),
        json!({ "total": 5, "completed": 5, "inProgress": -1, "failed": 0 }),
        json!({ "total": 5, "completed": 5, "inProgress": "0", "failed": 0 }),
    ] {
        let mut fetch = base_tenant_for_e8();
        fetch.set(
            collect::backup_restore_sessions_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                    "id": "rs-bad",
                    "status": "completed",
                    "completedDateTime": recent,
                    "restoreSessionArtifactCount": counts.clone()
                }
            ] })),
        );
        let res = run_e8(&fetch, &settings).await;
        assert_eq!(
            res[3].outcome(),
            Outcome::InsufficientEvidence,
            "counts={counts} must fail closed"
        );
        assert_eq!(
            replay_e8(&res[3]).unwrap().outcome,
            Outcome::InsufficientEvidence
        );
    }
}

#[tokio::test]
async fn m365_backup_policies_handles_offboard_inactive_and_mixed_transitional_statuses() {
    let settings =
        EssentialEightSettings::defaults().with_backup_policy_settings(&["exchange"], 180);

    // Documented non-active/offboarding statuses alone provide no protection -> Failed.
    for status in ["inactive", "offboardRequested", "offboarded"] {
        let mut fetch = base_tenant_for_e8();
        fetch.set(
            collect::backup_protection_policies_url(),
            Ok(json!({ "value": [
                {
                    "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                    "id": "pol-off",
                    "status": status,
                    "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
                }
            ] })),
        );
        let res = run_e8(&fetch, &settings).await;
        assert_eq!(res[2].outcome(), Outcome::Failed, "status={status}");
        assert_eq!(replay_e8(&res[2]).unwrap().outcome, Outcome::Failed);
    }

    // Active compliant policy + old offboarded policy -> Passed.
    let mut active_plus_offboarded = base_tenant_for_e8();
    active_plus_offboarded.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-ok",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-old",
                "status": "offboarded",
                "retentionSettings": [{ "interval": "P1D", "period": "P30D" }]
            }
        ] })),
    );
    let passed = run_e8(&active_plus_offboarded, &settings).await;
    assert_eq!(passed[2].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&passed[2]).unwrap().outcome, Outcome::Passed);

    // Active compliant policy + updating policy -> InsufficientEvidence (fail closed).
    let mut active_plus_updating = base_tenant_for_e8();
    active_plus_updating.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-ok",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-upd",
                "status": "updating",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let ie = run_e8(&active_plus_updating, &settings).await;
    assert_eq!(ie[2].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie[2]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    // Confirmed failure (activeWithErrors or short retention) still fails alongside unrecognized @odata.type.
    let mut fail_plus_unknown = base_tenant_for_e8();
    fail_plus_unknown.set(
        collect::backup_protection_policies_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeProtectionPolicy",
                "id": "pol-err",
                "status": "activeWithErrors",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            },
            {
                "@odata.type": "#microsoft.graph.customProtectionPolicy",
                "id": "pol-unknown",
                "status": "active",
                "retentionSettings": [{ "interval": "P1D", "period": "P365D" }]
            }
        ] })),
    );
    let failed = run_e8(&fail_plus_unknown, &settings).await;
    assert_eq!(failed[2].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&failed[2]).unwrap().outcome, Outcome::Failed);
}

#[tokio::test]
async fn global_reader_is_flagged_as_read_only_backup_role_and_modify_roles_are_distinguished() {
    // 283-22 & 283-34: Global Reader (f2ef992c-3afb-46b9-b7cf-a126ee74c451) is included as a
    // read-only backup-capable role, and can_modify_or_delete shapes holder observations.
    let global_reader = backup_capable_role(GLOBAL_READER).expect("Global Reader registered");
    assert_eq!(global_reader.display_name, "Global Reader");
    assert!(!global_reader.can_modify_or_delete);
    assert!(
        backup_capable_role(M365_BACKUP_ADMIN)
            .unwrap()
            .can_modify_or_delete
    );

    let mut fetch = base_tenant_for_e8();
    fetch.set(
        collect::roles_url(),
        Ok(json!({ "value": [
            { "id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN },
            { "id": GLOBAL_READER, "displayName": "Global Reader", "templateId": GLOBAL_READER },
            { "id": M365_BACKUP_ADMIN, "displayName": "Microsoft 365 Backup Administrator", "templateId": M365_BACKUP_ADMIN }
        ] })),
    );
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(BACKUP_ADMIN_1, "user", "Nadia Backup", M365_BACKUP_ADMIN),
            assignment(UNAUTHORIZED_USER, "user", "Unapproved Reader", GLOBAL_READER)
        ] })),
    );
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));

    let settings =
        EssentialEightSettings::defaults().with_approved_backup_admins(&[BACKUP_ADMIN_1]);
    let failed_reader = run_e8(&fetch, &settings).await;
    assert_eq!(failed_reader[0].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_reader[0]).unwrap().outcome,
        Outcome::Failed
    );
    let reader_obs = failed_reader[0]
        .observations()
        .iter()
        .find(|o| o.key == format!("unauthorized-holder:{UNAUTHORIZED_USER}"))
        .expect("unauthorized Global Reader observation");
    assert!(reader_obs.detail.contains("Global Reader"));
    assert!(reader_obs.detail.contains("read-only backup access"));

    // A modify/delete backup role holder reports access and modify/delete capability.
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(UNAUTHORIZED_USER, "user", "Rogue Admin", M365_BACKUP_ADMIN)
        ] })),
    );
    let failed_admin = run_e8(&fetch, &settings).await;
    let admin_obs = failed_admin[0]
        .observations()
        .iter()
        .find(|o| o.key == format!("unauthorized-holder:{UNAUTHORIZED_USER}"))
        .expect("unauthorized admin observation");
    assert!(admin_obs.detail.contains("access and modify/delete"));
}

#[tokio::test]
async fn restore_sessions_newest_within_interval_decides_and_scoping_ignores_ancient_unparseable() {
    let settings =
        EssentialEightSettings::defaults().with_restore_session_settings(&["exchange"], 90);
    let days_ago = |days: i64| (fixed_time() - Duration::days(days)).to_rfc3339();

    // Decision 9 / Q5: failed restore test followed by a newer passing one within interval -> Passed.
    let mut failed_then_passed = base_tenant_for_e8();
    failed_then_passed.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-old-fail",
                "status": "failed",
                "completedDateTime": days_ago(10),
                "restoreSessionArtifactCount": { "total": 5, "completed": 0, "failed": 5 }
            },
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-new-pass",
                "status": "completed",
                "completedDateTime": days_ago(2),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            }
        ] })),
    );
    let passed_retest = run_e8(&failed_then_passed, &settings).await;
    assert_eq!(passed_retest[3].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&passed_retest[3]).unwrap().outcome,
        Outcome::Passed
    );

    // Decision 9: passing restore test followed by a newer failed one -> Failed.
    let mut passed_then_failed = base_tenant_for_e8();
    passed_then_failed.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-old-pass",
                "status": "completed",
                "completedDateTime": days_ago(10),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-new-fail",
                "status": "failed",
                "completedDateTime": days_ago(2),
                "restoreSessionArtifactCount": { "total": 5, "completed": 0, "failed": 5 }
            }
        ] })),
    );
    let failed_newer = run_e8(&passed_then_failed, &settings).await;
    assert_eq!(failed_newer[3].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_newer[3]).unwrap().outcome,
        Outcome::Failed
    );

    // Decision 9 tie-breaker: equal timestamps fail closed.
    let mut tie = base_tenant_for_e8();
    tie.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-tie-pass",
                "status": "completed",
                "completedDateTime": days_ago(5),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-tie-fail",
                "status": "failed",
                "completedDateTime": days_ago(5),
                "restoreSessionArtifactCount": { "total": 5, "completed": 0, "failed": 5 }
            }
        ] })),
    );
    assert_eq!(run_e8(&tie, &settings).await[3].outcome(), Outcome::Failed);

    // 283-23: An ancient (2-year-old) unparseable session does NOT poison a fresh passing run.
    let mut ancient_unparseable_fresh_pass = base_tenant_for_e8();
    ancient_unparseable_fresh_pass.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-ancient-zero",
                "status": "completed",
                "completedDateTime": days_ago(730),
                "restoreSessionArtifactCount": { "total": 0, "completed": 0, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-fresh-pass",
                "status": "completed",
                "completedDateTime": days_ago(3),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            }
        ] })),
    );
    let passed_ancient = run_e8(&ancient_unparseable_fresh_pass, &settings).await;
    assert_eq!(passed_ancient[3].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&passed_ancient[3]).unwrap().outcome,
        Outcome::Passed
    );

    // Tampering interval from 90 to 800 days pulls the 2-year-old unparseable session into window
    // and replay rejects the tampered Passed outcome!
    let mut tampered = portable::export("northwind", &passed_ancient[3]).unwrap();
    tampered.record["settings"][1]["value"] = json!({ "kind": "days", "days": 800 });
    let tampered = readdress(tampered, M365_BACKUP_RESTORE_SESSIONS.check_prefix);
    assert!(
        tampered
            .replay_judged(rules::ESSENTIAL_EIGHT_RULES, &JUDGES)
            .is_err()
    );

    // 283-23: An ancient unparseable session with NO recent restore test MUST NOT hide Failed.
    let mut ancient_only = base_tenant_for_e8();
    ancient_only.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-ancient-zero",
                "status": "completed",
                "completedDateTime": days_ago(730),
                "restoreSessionArtifactCount": { "total": 0, "completed": 0, "failed": 0 }
            }
        ] })),
    );
    let failed_stale = run_e8(&ancient_only, &settings).await;
    assert_eq!(failed_stale[3].outcome(), Outcome::Failed);
    assert_eq!(
        replay_e8(&failed_stale[3]).unwrap().outcome,
        Outcome::Failed
    );

    // 283-23: Non-corrupt unrecognized @odata.type inside window yields InsufficientEvidence,
    // while an ancient one outside the window does not poison a fresh pass.
    let mut unknown_in_window = base_tenant_for_e8();
    unknown_in_window.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-fresh-pass",
                "status": "completed",
                "completedDateTime": days_ago(10),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.teamsRestoreSession",
                "id": "rs-unknown-workload",
                "status": "completed",
                "completedDateTime": days_ago(2),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            }
        ] })),
    );
    let ie_unknown = run_e8(&unknown_in_window, &settings).await;
    assert_eq!(ie_unknown[3].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&ie_unknown[3]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );

    let mut unknown_ancient = base_tenant_for_e8();
    unknown_ancient.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-fresh-pass",
                "status": "completed",
                "completedDateTime": days_ago(10),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.teamsRestoreSession",
                "id": "rs-unknown-old",
                "status": "completed",
                "completedDateTime": days_ago(730),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            }
        ] })),
    );
    let passed_ancient_unknown = run_e8(&unknown_ancient, &settings).await;
    assert_eq!(passed_ancient_unknown[3].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&passed_ancient_unknown[3]).unwrap().outcome,
        Outcome::Passed
    );

    // An in-progress ("active") session with no failures does not poison an existing passing run.
    let mut with_in_progress = base_tenant_for_e8();
    with_in_progress.set(
        collect::backup_restore_sessions_url(),
        Ok(json!({ "value": [
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-fresh-pass",
                "status": "completed",
                "completedDateTime": days_ago(10),
                "restoreSessionArtifactCount": { "total": 5, "completed": 5, "failed": 0 }
            },
            {
                "@odata.type": "#microsoft.graph.exchangeRestoreSession",
                "id": "rs-running",
                "status": "active",
                "completedDateTime": null,
                "restoreSessionArtifactCount": { "total": 5, "completed": 2, "inProgress": 3, "failed": 0 }
            }
        ] })),
    );
    assert_eq!(
        run_e8(&with_in_progress, &settings).await[3].outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn device_os_normalizes_windows_editions_legacy_versions_linux_distros_and_emits_missing_telemetry_diagnostics()
 {
    // 283-24: Windows edition/version-prefixed strings and Linux distro-version strings normalize.
    for (os, ver, expected) in [
        ("Windows 7", "6.1.7601", Some("windows:6.1.7601")),
        ("Windows 8.1", "6.3.9600", Some("windows:6.3.9600")),
        (
            "Windows 10 Enterprise",
            "10.0.19045.5011",
            Some("windows:10.0.19045.5011"),
        ),
        (
            "Windows 11 Pro",
            "10.0.26300.10075",
            Some("windows:10.0.26300.10075"),
        ),
        (
            "Windows Server 2022 Datacenter",
            "10.0.20348.2849",
            Some("windows-server:10.0.20348.2849"),
        ),
        // 349-9: Hybrid Entra-joined Windows Server 2022 often reports operatingSystem="Windows";
        // build 10.0.20348.* is exclusively Windows Server 2022 LTSC.
        (
            "Windows",
            "10.0.20348.2849",
            Some("windows-server:10.0.20348.2849"),
        ),
        // Canonical version segments strip leading zeros (`22.04.4` -> `linux:22.4.4`) so they
        // match `is_canonical_os_release` and `SUPPORTED_OS_RELEASES` (`linux:22.4`).
        ("Ubuntu 22.04.4 LTS", "22.04.4", Some("linux:22.4.4")),
        ("Red Hat Enterprise Linux 9.4", "9.4", Some("linux:9.4")),
        ("Debian GNU/Linux 12", "12.8", Some("linux:12.8")),
        ("Windows Phone 8.1", "8.10", None),
        ("Solaris 11", "11.4", None),
    ] {
        assert_eq!(
            normalize_observed_device_os(Some(os), Some(ver)).as_deref(),
            expected,
            "os={os} ver={ver}"
        );
    }

    let recent = (fixed_time() - Duration::days(2)).to_rfc3339();
    let settings = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["linux:22.4=2027-04-30"]);

    // Legacy hybrid-joined Windows 7 fails as EOL instead of degrading to missing_telemetry.
    let mut win7 = base_tenant_for_e8();
    win7.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-win7", "legacy-pc", Some("Windows 7"), Some("6.1.7601"), Some(true), Some(&recent))
        ] })),
    );
    let failed_win7 = run_e8(&win7, &settings).await;
    assert_eq!(failed_win7[1].outcome(), Outcome::Failed);
    assert!(
        failed_win7[1]
            .observations()
            .iter()
            .any(|o| o.key == "device-noncompliant:d-win7")
    );
    assert_eq!(replay_e8(&failed_win7[1]).unwrap().outcome, Outcome::Failed);

    // Windows 11 Pro + Ubuntu 22.04.4 LTS both normalize and pass.
    let mut modern = base_tenant_for_e8();
    modern.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-w11", "eng-laptop", Some("Windows 11 Pro"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d-ub", "dev-box", Some("Ubuntu 22.04.4 LTS"), Some("22.04.4"), Some(true), Some(&recent))
        ] })),
    );
    let passed_modern = run_e8(&modern, &settings).await;
    assert_eq!(passed_modern[1].outcome(), Outcome::Passed);
    assert_eq!(
        replay_e8(&passed_modern[1]).unwrap().outcome,
        Outcome::Passed
    );

    // Missing telemetry devices emit bounded diagnostic observations naming offending devices.
    let mut missing = base_tenant_for_e8();
    missing.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-null-en", "null-enabled", Some("Windows"), Some("10.0.26300"), None, Some(&recent)),
            device_json("d-no-signin", "no-signin", Some("Windows"), Some("10.0.26300"), Some(true), None),
            device_json("d-solaris", "legacy-unix", Some("Solaris 11"), Some("11.4"), Some(true), Some(&recent))
        ] })),
    );
    let ie_missing = run_e8(&missing, &settings).await;
    assert_eq!(ie_missing[1].outcome(), Outcome::InsufficientEvidence);
    for id in ["d-null-en", "d-no-signin", "d-solaris"] {
        assert!(
            ie_missing[1]
                .observations()
                .iter()
                .any(|o| o.key == format!("device-missing-telemetry:{id}")),
            "expected diagnostic missing_telemetry observation for {id}"
        );
    }

    // 500 missing-telemetry devices stay bounded under portable::MAX_BYTES and replay cleanly.
    let many_missing: Vec<Value> = (0_u32..500)
        .map(|i| {
            device_json(
                &format!("dm-{i:04}"),
                &format!("unknown-os-{i:04}"),
                Some("Solaris 11"),
                Some("11.4"),
                Some(true),
                Some(&recent),
            )
        })
        .collect();
    let mut big_missing = base_tenant_for_e8();
    big_missing.set(collect::devices_url(), Ok(json!({ "value": many_missing })));
    let res_big = run_e8(&big_missing, &settings).await;
    assert_eq!(res_big[1].outcome(), Outcome::InsufficientEvidence);
    assert!(portable::fits("northwind", &res_big[1]));
    assert!(
        res_big[1]
            .observations()
            .iter()
            .any(|o| o.key == "devices-not-listed")
    );
    let bundle = portable::export("northwind", &res_big[1]).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let verified = portable::verify_judged(
        bytes.as_slice(),
        &digest,
        rules::ESSENTIAL_EIGHT_RULES,
        &JUDGES,
    )
    .unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn devices_url_requests_graph_max_top_999_and_list_all_follows_pages_without_artificial_cap()
{
    // 283-34 + Decision 2: devices_url requests Graph's documented max $top=999, and list_all
    // follows all pages until @odata.nextLink ends without an arbitrary page-count cap.
    assert!(collect::devices_url().contains("$top=999"));

    let mut fetch = base_tenant_for_e8();
    let base = format!("{}/devices?$top=999", crate::entra::source::GRAPH);
    for page in 0_u32..12 {
        let url = if page == 0 {
            base.clone()
        } else {
            format!("{base}&$skiptoken=p{page}")
        };
        let body = if page < 11 {
            json!({
                "value": [{ "id": format!("d-{page}") }],
                "@odata.nextLink": format!("{base}&$skiptoken=p{}", page + 1)
            })
        } else {
            json!({ "value": [{ "id": format!("d-{page}") }] })
        };
        fetch.set(url, Ok(body));
    }
    let listing = list_all(&fetch, base.clone()).await;
    assert_eq!(listing.gap, None);
    assert_eq!(listing.items.len(), 12);

    // A page missing its "value" array records a gap (never empty).
    let mut bad_page = base_tenant_for_e8();
    bad_page.set(
        base.clone(),
        Ok(json!({ "@odata.context": "missing-value" })),
    );
    let broken = list_all(&bad_page, base).await;
    assert_eq!(broken.gap, Some(SourceError::Unavailable));
}

#[tokio::test]
async fn ian_546_entra_lifecycle_catalog_ism_1407_split_and_v1_replay() {
    let recent = (fixed_time() - Duration::days(2)).to_rfc3339();
    let base_settings = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_no_os_support_date_overrides()
        .with_no_os_release_currency_overrides();

    // 1. Windows 11 26H2 (Latest, EOS 2028-10-10) + Windows 11 25H2 (Previous, EOS 2027-10-12)
    //    pass BOTH ISM-1501 and ISM-1407 with unset or confirmed-none overrides.
    let mut current_win = base_tenant_for_e8();
    current_win.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-26h2", "win11-26h2", Some("Windows"), Some("10.0.26300.10075"), Some(true), Some(&recent)),
            device_json("d-25h2", "win11-25h2", Some("Windows"), Some("10.0.26200.4100"), Some(true), Some(&recent))
        ] })),
    );
    for settings in [
        EssentialEightSettings::defaults().with_active_device_window_days(30),
        base_settings.clone(),
    ] {
        let res = run_e8(&current_win, &settings).await;
        assert_eq!(res[1].collection().rule.id, DEVICE_OS_VERSION_INVENTORY.id);
        assert_eq!(res[1].outcome(), Outcome::Passed);
        assert_eq!(replay_e8(&res[1]).unwrap().outcome, Outcome::Passed);
        assert_eq!(res[4].collection().rule.id, DEVICE_OS_RELEASE_CURRENCY.id);
        assert_eq!(res[4].outcome(), Outcome::Passed);
        assert_eq!(replay_e8(&res[4]).unwrap().outcome, Outcome::Passed);
    }

    // 2. Windows Server 2019 (10.0.17763, extended support until 2029-01-09, Older than N-1):
    //    PASSES ISM-1501 (vendor-supported) while FAILING ISM-1407 (older than Server 2025/2022).
    let mut win_server_2019 = base_tenant_for_e8();
    win_server_2019.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-2019", "app-srv-2019", Some("WindowsServer"), Some("10.0.17763.6189"), Some(true), Some(&recent))
        ] })),
    );
    let split = run_e8(&win_server_2019, &base_settings).await;
    assert_eq!(split[1].outcome(), Outcome::Passed, "ISM-1501 must pass");
    assert_eq!(replay_e8(&split[1]).unwrap().outcome, Outcome::Passed);
    assert_eq!(split[4].outcome(), Outcome::Failed, "ISM-1407 must fail");
    assert_eq!(replay_e8(&split[4]).unwrap().outcome, Outcome::Failed);

    // 3. Windows 11 24H2 (10.0.26100): Home/Pro ended 2026-10-13 -> fails both on 2026-12-06;
    //    Enterprise override extends EOS to 2027-10-12 so ISM-1501 passes while ISM-1407 still fails.
    let mut win11_24h2 = base_tenant_for_e8();
    win11_24h2.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-24h2", "ent-laptop", Some("Windows"), Some("10.0.26100.9974"), Some(true), Some(&recent))
        ] })),
    );
    let ent_settings = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["windows:10.0.26100=2027-10-12"]);
    let ent_res = run_e8(&win11_24h2, &ent_settings).await;
    assert_eq!(ent_res[1].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&ent_res[1]).unwrap().outcome, Outcome::Passed);
    assert_eq!(ent_res[4].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&ent_res[4]).unwrap().outcome, Outcome::Failed);

    // 4. Apple/Android devices (macOS 26, iOS 26, Android 17): no published fixed vendor EOS date
    //    (InsufficientEvidence on ISM-1501), yet current N / N-1 releases PASS ISM-1407.
    let mut apple_android = base_tenant_for_e8();
    apple_android.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-mac", "macbook", Some("macOS"), Some("26.7.3"), Some(true), Some(&recent)),
            device_json("d-ios", "iphone", Some("iOS"), Some("26.2"), Some(true), Some(&recent)),
            device_json("d-and", "pixel", Some("AndroidEnterprise"), Some("17.0"), Some(true), Some(&recent))
        ] })),
    );
    let mobile_res = run_e8(&apple_android, &base_settings).await;
    assert_eq!(mobile_res[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        replay_e8(&mobile_res[1]).unwrap().outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(mobile_res[4].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&mobile_res[4]).unwrap().outcome, Outcome::Passed);

    // 5. Older macOS 15 and Android 15 fail ISM-1407.
    let mut older_apple_android = base_tenant_for_e8();
    older_apple_android.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-mac15", "old-mac", Some("macOS"), Some("15.7"), Some(true), Some(&recent)),
            device_json("d-and15", "old-and", Some("Android"), Some("15.0"), Some(true), Some(&recent))
        ] })),
    );
    let old_res = run_e8(&older_apple_android, &base_settings).await;
    assert_eq!(old_res[4].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&old_res[4]).unwrap().outcome, Outcome::Failed);

    // 6. Generic Linux kernel stays InsufficientEvidence on both until overridden.
    let mut linux = base_tenant_for_e8();
    linux.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json("d-lin", "linux-ws", Some("Linux"), Some("6.8.0"), Some(true), Some(&recent))
        ] })),
    );
    let lin_ie = run_e8(&linux, &base_settings).await;
    assert_eq!(lin_ie[1].outcome(), Outcome::InsufficientEvidence);
    assert_eq!(lin_ie[4].outcome(), Outcome::InsufficientEvidence);

    let lin_pass_settings = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_support_date_overrides(&["linux:6.8=2029-05-31"])
        .with_os_release_currency_overrides(&["linux:6.8=previous"]);
    let lin_pass = run_e8(&linux, &lin_pass_settings).await;
    assert_eq!(lin_pass[1].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&lin_pass[1]).unwrap().outcome, Outcome::Passed);
    assert_eq!(lin_pass[4].outcome(), Outcome::Passed);
    assert_eq!(replay_e8(&lin_pass[4]).unwrap().outcome, Outcome::Passed);

    let lin_fail_currency = EssentialEightSettings::defaults()
        .with_active_device_window_days(30)
        .with_os_release_currency_overrides(&["linux:6.8=older"]);
    let lin_fail = run_e8(&linux, &lin_fail_currency).await;
    assert_eq!(lin_fail[4].outcome(), Outcome::Failed);
    assert_eq!(replay_e8(&lin_fail[4]).unwrap().outcome, Outcome::Failed);

    // 7. Historical @1 bundle (microsoft-entra-id-device-os-version-inventory@1) remains replayable.
    let mut v1_bundle = portable::export("northwind", &split[1]).unwrap();
    v1_bundle.record["rule"]["id"] = json!(DEVICE_OS_VERSION_INVENTORY_V1.id);
    v1_bundle.record["rule"]["version"] = json!(DEVICE_OS_VERSION_INVENTORY_V1.version);
    v1_bundle.record["outcome"] = json!("passed");
    v1_bundle.record["settings"] = json!([
        {
            "key": "active_device_window_days",
            "label": "Active device sign-in window",
            "state": "operator",
            "value": { "kind": "days", "days": 30 }
        },
        {
            "key": "supported_os_releases",
            "label": "Supported OS releases",
            "state": "operator",
            "value": { "kind": "names", "names": ["windows-server:10.0.17763"] }
        }
    ]);
    v1_bundle.record["judged"] = json!({
        "listed": true,
        "totalDevices": 1,
        "disabledDevices": 0,
        "missingTelemetry": 0,
        "unclassifiedSignIn": 0,
        "staleDevices": 0,
        "activeDevices": 1,
        "observedActiveReleases": ["windows-server:10.0.17763.6189"],
        "oldestActiveSignIn": recent,
        "newestActiveSignIn": recent,
        "newestStaleSignIn": null
    });
    let v1_bundle = readdress(v1_bundle, DEVICE_OS_VERSION_INVENTORY_V1.check_prefix);
    let verified = v1_bundle
        .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
        .expect("historical @1 Entra device OS bundle must replay cleanly");
    assert_eq!(verified.outcome, Outcome::Passed);

    // Tampering the @1 supported_os_releases list must fail historical replay!
    let mut v1_tampered = v1_bundle;
    v1_tampered.record["settings"][1]["value"] = json!({
        "kind": "names",
        "names": ["windows-server:10.0.26100"]
    });
    let v1_tampered = readdress(v1_tampered, DEVICE_OS_VERSION_INVENTORY_V1.check_prefix);
    assert!(
        v1_tampered
            .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
            .is_err()
    );

    // 8. 349-9: Hybrid Entra-joined Windows Server 2022 reporting operatingSystem="Windows" with
    //    server-only build 10.0.20348.* resolves to entra-windows-server-2022 and passes both
    //    ISM-1501 and ISM-1407 with clean offline replay.
    let mut hybrid_ws2022 = base_tenant_for_e8();
    hybrid_ws2022.set(
        collect::devices_url(),
        Ok(json!({ "value": [
            device_json(
                "d-ws2022",
                "srv-2022",
                Some("Windows"),
                Some("10.0.20348.2849"),
                Some(true),
                Some(&recent),
            )
        ] })),
    );
    let ws2022_res = run_e8(&hybrid_ws2022, &base_settings).await;
    assert_eq!(ws2022_res[1].outcome(), Outcome::Passed);
    assert_eq!(ws2022_res[4].outcome(), Outcome::Passed);
    assert!(
        ws2022_res[1]
            .observations()
            .iter()
            .any(|o| o.detail.contains("entra-windows-server-2022")),
        "expected entra-windows-server-2022 provenance: {:?}",
        ws2022_res[1].observations()
    );
    assert_eq!(replay_e8(&ws2022_res[1]).unwrap().outcome, Outcome::Passed);
    assert_eq!(replay_e8(&ws2022_res[4]).unwrap().outcome, Outcome::Passed);
}
