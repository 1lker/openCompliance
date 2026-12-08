use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    CHROME_POLICY_SCOPE, CHROME_REPORTS_SCOPE, CHROMEOS_DEVICES_SCOPE, EssentialEightReading,
    GROUP_MEMBER_SCOPE, MOBILE_DEVICES_SCOPE, ORGUNIT_SCOPE, POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE,
    SCOPES, SourceError,
    chrome_policy::{OrgUnit, OuPolicies, ResolvedPolicy, Snapshot as ChromePolicySnapshot},
    chrome_reports::{BrowserVersionReport, InstalledAppReport, Snapshot as ChromeReportsSnapshot},
    constants::{
        SCHEMA_ADS_INTRUSIVE, SCHEMA_EXTENSION_BLOCKLIST, SCHEMA_EXTENSION_FORCELIST,
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL, SCHEMA_SITE_PER_PROCESS,
    },
    devices::{ChromeOsDevice, DeviceReading, MobileDevice},
    portable::digest,
};
use serde_json::json;

use super::{
    AD_BLOCKER_EXTENSION_IDS, CATALOG, CHROME_BROWSER_POLICIES, CHROME_BROWSER_VERSION_EXTENSIONS,
    CHROMEOS_MOBILE_OS_EOL, EssentialEightTestSettings, JUDGES, MAX_SYNC_AGE_DAYS, PARAMETERS,
    REQUIRED_POLICY_SCHEMAS, RULES, SUPPORTED_CHROME_MAJOR_VERSIONS, SUPPORTED_OS_RELEASES,
    UNSUPPORTED_EXTENSION_IDS, results,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome,
        google_directory::Run,
        portable::{self, Bundle, FORMAT},
    },
    test_settings::{Settings, Value},
};

const AD_BLOCKER_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BAD_EXT_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn all_scopes() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn legacy_four_scopes() -> Vec<String> {
    vec![
        READ_SCOPE.to_owned(),
        ROLE_SCOPE.to_owned(),
        GROUP_MEMBER_SCOPE.to_owned(),
        POLICY_SCOPE.to_owned(),
    ]
}

fn run(granted: &[String]) -> Run<'_> {
    Run {
        workspace: "northwind",
        customer: "Cfixture",
        granted,
        started_at: at("2026-12-06T10:00:00Z"),
        finished_at: at("2026-12-06T10:00:05Z"),
    }
}

fn policy(ou_id: &str, schema: &str, value: serde_json::Value) -> ResolvedPolicy {
    ResolvedPolicy {
        target_resource: format!("orgunits/{ou_id}"),
        additional_target_keys: BTreeMap::new(),
        policy_schema: schema.to_owned(),
        value,
        source_resource: Some(format!("orgunits/{ou_id}")),
    }
}

fn passing_reading() -> EssentialEightReading {
    let future_aue = at("2029-06-01T00:00:00Z").timestamp_millis().to_string();
    EssentialEightReading {
        chrome_policies: Ok(ChromePolicySnapshot {
            org_units: vec![OuPolicies {
                org_unit: OrgUnit {
                    org_unit_id: "03phroot".to_owned(),
                    org_unit_path: "/".to_owned(),
                    name: Some("Root".to_owned()),
                },
                policies: vec![
                    policy(
                        "03phroot",
                        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                        json!({ "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }),
                    ),
                    policy(
                        "03phroot",
                        SCHEMA_SITE_PER_PROCESS,
                        json!({ "sitePerProcess": true }),
                    ),
                    policy(
                        "03phroot",
                        SCHEMA_ADS_INTRUSIVE,
                        json!({ "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }),
                    ),
                    policy(
                        "03phroot",
                        SCHEMA_EXTENSION_BLOCKLIST,
                        json!({ "extensionInstallBlocklist": ["*"] }),
                    ),
                    policy(
                        "03phroot",
                        SCHEMA_EXTENSION_FORCELIST,
                        json!({ "extensionInstallForcelist": [AD_BLOCKER_ID] }),
                    ),
                ],
            }],
        }),
        devices: DeviceReading {
            chromeos: Ok(vec![ChromeOsDevice {
                device_id: "cb-1".to_owned(),
                status: Some("ACTIVE".to_owned()),
                last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
                os_version: Some("132.0.6834.154".to_owned()),
                platform_version: None,
                auto_update_through: None,
                auto_update_expiration: Some(future_aue),
                support_end_date: None,
                org_unit_path: Some("/".to_owned()),
            }]),
            mobile: Ok(vec![MobileDevice {
                resource_id: "m-1".to_owned(),
                device_id: Some("m-1".to_owned()),
                status: Some("APPROVED".to_owned()),
                last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
                os: Some("Android 15".to_owned()),
                release_version: Some("15".to_owned()),
                build_number: None,
                security_patch_level: None,
                device_type: Some("ANDROID".to_owned()),
            }]),
        },
        chrome_reports: Ok(ChromeReportsSnapshot {
            browser_versions: vec![BrowserVersionReport {
                version: "132.0.6834.154".to_owned(),
                channel: Some("STABLE".to_owned()),
                count: 25,
                system: Some("SYSTEM_MAC".to_owned()),
                device_os_version: None,
            }],
            installed_apps: vec![InstalledAppReport {
                app_id: AD_BLOCKER_ID.to_owned(),
                app_type: Some("EXTENSION".to_owned()),
                app_install_type: Some("ADMIN".to_owned()),
                app_source: Some("CHROME_WEBSTORE".to_owned()),
                display_name: Some("Ad Blocker".to_owned()),
                browser_device_count: 25,
                os_user_count: 0,
                profile_count: 0,
                disabled: false,
            }],
        }),
    }
}

fn configured_settings() -> EssentialEightTestSettings {
    EssentialEightTestSettings {
        chrome_policies: Settings::defaults(PARAMETERS[0].parameters)
            .with(
                AD_BLOCKER_EXTENSION_IDS.key,
                Value::Names {
                    names: vec![AD_BLOCKER_ID.to_owned()],
                },
            )
            .with(REQUIRED_POLICY_SCHEMAS.key, Value::Names { names: vec![] }),
        device_os_eol: Settings::defaults(PARAMETERS[1].parameters)
            .with(
                SUPPORTED_OS_RELEASES.key,
                Value::Names {
                    names: vec!["chromeos:132".to_owned(), "android:15".to_owned()],
                },
            )
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
        chrome_reports: Settings::defaults(PARAMETERS[2].parameters)
            .with(
                SUPPORTED_CHROME_MAJOR_VERSIONS.key,
                Value::Names {
                    names: vec!["131".to_owned(), "132".to_owned()],
                },
            )
            .with(
                UNSUPPORTED_EXTENSION_IDS.key,
                Value::Names {
                    names: vec![BAD_EXT_ID.to_owned()],
                },
            ),
    }
}

fn replay(result: &CheckResult) -> Outcome {
    let bundle = portable::export("northwind", result).unwrap();
    bundle.replay_judged(RULES, &JUDGES).unwrap().outcome
}

fn edited(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    use sha2::{Digest, Sha256};
    let mut document = result.document().unwrap();
    edit(&mut document);
    document.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&document).unwrap());
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!("{}-{digest:x}", result.collection().rule.check_prefix),
        record: document,
    }
}

#[test]
fn catalog_entries_match_rules_and_have_no_invented_defaults() {
    assert_eq!(CATALOG.len(), 3);
    assert_eq!(RULES.len(), 3);
    assert_eq!(PARAMETERS.len(), 3);
    assert_eq!(JUDGES.len(), 3);
    for (i, entry) in CATALOG.iter().enumerate() {
        assert_eq!(entry.rule, RULES[i]);
        assert_eq!(entry.versions[0].version, entry.rule.version);
        assert!(!entry.rule.permissions.is_empty());
        assert_eq!(PARAMETERS[i].rule_id, entry.rule.id);
        assert_eq!(JUDGES[i].rule_id, entry.rule.id);
        assert_eq!(JUDGES[i].rule_version, entry.rule.version);
        for param in PARAMETERS[i].parameters {
            assert!(
                param.default.is_none(),
                "{} must leave {} unset (no invented ISM numbers)",
                entry.rule.id,
                param.key
            );
        }
    }
}

#[test]
fn all_three_rules_pass_and_replay_offline_when_configured_and_compliant() {
    let granted = all_scopes();
    let out = results(&run(&granted), &passing_reading(), &configured_settings());
    for result in &out {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert!(portable::fits("northwind", result));
        assert_eq!(replay(result), Outcome::Passed);
    }
}

#[test]
fn unset_defaults_return_insufficient_evidence_and_replay_offline() {
    let granted = all_scopes();
    let out = results(
        &run(&granted),
        &passing_reading(),
        &EssentialEightTestSettings::defaults(),
    );
    let expected_blocking: [&[&str]; 3] = [
        &[AD_BLOCKER_EXTENSION_IDS.key, REQUIRED_POLICY_SCHEMAS.key],
        &[SUPPORTED_OS_RELEASES.key, MAX_SYNC_AGE_DAYS.key],
        &[
            SUPPORTED_CHROME_MAJOR_VERSIONS.key,
            UNSUPPORTED_EXTENSION_IDS.key,
        ],
    ];
    for (result, blocking) in out.iter().zip(expected_blocking) {
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{}",
            result.collection().rule.id
        );
        assert_eq!(
            result.blocking_settings(),
            blocking,
            "{}",
            result.collection().rule.id
        );
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.key == "setting-missing"),
            "{}",
            result.collection().rule.id
        );
        assert_eq!(replay(result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn all_three_rules_fail_and_replay_offline_on_violations() {
    let granted = all_scopes();
    let mut reading = passing_reading();
    // 1. Chrome policies: disable SitePerProcess
    reading.chrome_policies.as_mut().unwrap().org_units[0].policies[1].value =
        json!({ "sitePerProcess": false });
    // 2. Devices: ChromeOS past autoUpdateExpiration
    reading.devices.chromeos.as_mut().unwrap()[0].auto_update_expiration =
        Some(at("2026-01-01T00:00:00Z").timestamp_millis().to_string());
    // 3. Chrome reports: flagged unsupported extension installed
    reading
        .chrome_reports
        .as_mut()
        .unwrap()
        .installed_apps
        .push(InstalledAppReport {
            app_id: BAD_EXT_ID.to_owned(),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("NORMAL".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some("Abandoned Extension".to_owned()),
            browser_device_count: 3,
            os_user_count: 0,
            profile_count: 0,
            disabled: false,
        });

    let out = results(&run(&granted), &reading, &configured_settings());
    for result in &out {
        assert_eq!(
            result.outcome(),
            Outcome::Failed,
            "{}",
            result.collection().rule.id
        );
        assert_eq!(replay(result), Outcome::Failed);
    }
}

#[test]
fn legacy_four_scope_connection_degrades_cleanly_and_distinguishes_auth_from_missing_scope() {
    // 1. Legacy 4-scope connection: missing the 5 new scopes -> InsufficientEvidence naming scopes.
    let legacy = legacy_four_scopes();
    let missing_reading = EssentialEightReading::unread(SourceError::ScopeDenied);
    let out = results(&run(&legacy), &missing_reading, &configured_settings());
    for (result, expected_scope) in [
        (&out[0], CHROME_POLICY_SCOPE),
        (&out[1], CHROMEOS_DEVICES_SCOPE),
        (&out[2], CHROME_REPORTS_SCOPE),
    ] {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::MissingPermission]
        );
        let gap_text: String = result
            .observations()
            .iter()
            .filter(|o| o.key.starts_with("evidence-gap"))
            .map(|o| o.detail.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(gap_text.contains(expected_scope), "{gap_text}");
        assert_eq!(replay(result), Outcome::InsufficientEvidence);
    }

    // 2. Expired/revoked OAuth token (Authentication) classifies as SourceUnavailable (not
    // MissingPermission) and does NOT claim a scope is missing.
    let auth_reading = EssentialEightReading::unread(SourceError::Authentication);
    let out = results(&run(&[]), &auth_reading, &configured_settings());
    for (result, scope) in [
        (&out[0], ORGUNIT_SCOPE),
        (&out[1], MOBILE_DEVICES_SCOPE),
        (&out[2], CHROME_REPORTS_SCOPE),
    ] {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SourceUnavailable],
            "{}",
            result.collection().rule.id
        );
        let gap_text: String = result
            .observations()
            .iter()
            .filter(|o| o.key.starts_with("evidence-gap"))
            .map(|o| o.detail.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(!gap_text.contains(scope), "{gap_text}");
        assert!(
            gap_text.to_ascii_lowercase().contains("token")
                || gap_text.to_ascii_lowercase().contains("expired")
                || gap_text.to_ascii_lowercase().contains("revoked"),
            "{gap_text}"
        );
        assert_eq!(replay(result), Outcome::InsufficientEvidence);
    }

    // 3. Partial device scope with expired ChromeOS device STILL fails under coverage rule.
    let mut partial_reading = passing_reading();
    partial_reading.devices.chromeos.as_mut().unwrap()[0].auto_update_expiration =
        Some(at("2026-01-01T00:00:00Z").timestamp_millis().to_string());
    partial_reading.devices.mobile = Err(SourceError::ScopeDenied);
    let chromeos_only = vec![CHROMEOS_DEVICES_SCOPE.to_owned()];
    let [_, device_result, _] = results(
        &run(&chromeos_only),
        &partial_reading,
        &EssentialEightTestSettings::defaults(),
    );
    assert_eq!(device_result.outcome(), Outcome::Failed);
    assert_eq!(
        device_result.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(replay(&device_result), Outcome::Failed);
}

#[test]
fn replay_rejects_forged_overflowing_inconsistent_or_denormalized_records() {
    let granted = all_scopes();
    let [policies, devices, reports] =
        results(&run(&granted), &passing_reading(), &configured_settings());

    // 1. Forging outcome from passed to failed is rejected.
    for result in [&policies, &devices, &reports] {
        let forged = edited(result, |doc| {
            doc["outcome"] = json!("failed");
        });
        assert!(
            forged.replay_judged(RULES, &JUDGES).is_err(),
            "{}",
            result.collection().rule.id
        );
    }

    // 2. Checked arithmetic overflow on DeviceOsInputs (`activeChromeos + activeMobile`) rejected.
    let overflow_devices = edited(&devices, |doc| {
        doc["judged"]["activeChromeos"] = json!(usize::MAX);
        doc["judged"]["activeMobile"] = json!(1);
    });
    assert!(overflow_devices.replay_judged(RULES, &JUDGES).is_err());

    // 3. Impossible count (`expiredChromeos > activeChromeos`) rejected.
    let impossible_expired = edited(&devices, |doc| {
        doc["judged"]["expiredChromeos"] = json!(5);
        doc["outcome"] = json!("failed");
    });
    assert!(impossible_expired.replay_judged(RULES, &JUDGES).is_err());

    // 4. Duplicate / unsorted extension table, duplicate / out-of-bounds indices, and unreferenced
    // table entries in ChromePolicyInputs rejected.
    let dup_ext_table = edited(&policies, |doc| {
        doc["judged"]["extensions"] = json!([AD_BLOCKER_ID, AD_BLOCKER_ID]);
    });
    assert!(dup_ext_table.replay_judged(RULES, &JUDGES).is_err());
    let dup_ext_idx = edited(&policies, |doc| {
        doc["judged"]["orgUnits"][0]["forceInstalledExtensions"] = json!([0, 0]);
    });
    assert!(dup_ext_idx.replay_judged(RULES, &JUDGES).is_err());
    let oob_schema_idx = edited(&policies, |doc| {
        doc["judged"]["orgUnits"][0]["mandatorySchemas"] = json!([99]);
    });
    assert!(oob_schema_idx.replay_judged(RULES, &JUDGES).is_err());
    let unreferenced_ext = edited(&policies, |doc| {
        doc["judged"]["extensions"] = json!([AD_BLOCKER_ID, BAD_EXT_ID]);
    });
    assert!(unreferenced_ext.replay_judged(RULES, &JUDGES).is_err());

    // 5. Denormalized uppercase setting in recorded settings rejected.
    let denorm_setting = edited(&policies, |doc| {
        doc["settings"][0]["value"]["names"] = json!([AD_BLOCKER_ID.to_ascii_uppercase()]);
    });
    assert!(denorm_setting.replay_judged(RULES, &JUDGES).is_err());

    // 6. Inconsistent ChromeReportsInputs (`read: false` with active browsers) rejected.
    let bad_reports = edited(&reports, |doc| {
        doc["judged"]["read"] = json!(false);
    });
    assert!(bad_reports.replay_judged(RULES, &JUDGES).is_err());

    // 7. DeviceOsInputs tampering: removing oldestLastSync or observedVersions when
    // missingTelemetry == 0 and total_active > 0 is rejected, and future oldestLastSync is
    // rejected (283-36).
    let stripped_sync = edited(&devices, |doc| {
        doc["judged"]
            .as_object_mut()
            .unwrap()
            .remove("oldestLastSync");
    });
    assert!(stripped_sync.replay_judged(RULES, &JUDGES).is_err());
    let future_sync = edited(&devices, |doc| {
        doc["judged"]["oldestLastSync"] = json!("2099-01-01T00:00:00Z");
    });
    assert!(future_sync.replay_judged(RULES, &JUDGES).is_err());
    let stripped_versions = edited(&devices, |doc| {
        doc["judged"]["observedVersions"] = json!([]);
    });
    assert!(stripped_versions.replay_judged(RULES, &JUDGES).is_err());

    // 8. ChromeReportsInputs tampering: empty observedMajors, unconfigured matched extension, or
    // matched count exceeding activeAppCount are rejected.
    let stripped_majors = edited(&reports, |doc| {
        doc["judged"]["observedMajors"] = json!([]);
    });
    assert!(stripped_majors.replay_judged(RULES, &JUDGES).is_err());
    let unconfigured_match = edited(&reports, |doc| {
        doc["judged"]["matchedUnsupportedExtensions"] = json!([AD_BLOCKER_ID]);
        doc["outcome"] = json!("failed");
    });
    assert!(unconfigured_match.replay_judged(RULES, &JUDGES).is_err());
    let impossible_matched = edited(&reports, |doc| {
        doc["judged"]["activeAppCount"] = json!(0);
        doc["judged"]["activeExtensionCount"] = json!(0);
        doc["judged"]["matchedUnsupportedExtensions"] = json!([BAD_EXT_ID]);
        doc["outcome"] = json!("failed");
    });
    assert!(impossible_matched.replay_judged(RULES, &JUDGES).is_err());

    // 9. Duplicate observation keys in any portable export bundle are rejected (283-1).
    let dup_obs_key = edited(&policies, |doc| {
        let mut copy = doc["observations"][0].clone();
        copy["detail"] = json!("conflicting detail with the same key");
        doc["observations"].as_array_mut().unwrap().push(copy);
    });
    assert!(dup_obs_key.replay_judged(RULES, &JUDGES).is_err());

    // Confirm rule IDs match expected stable names.
    assert_eq!(
        CHROME_BROWSER_POLICIES.id,
        "google-workspace.chrome-browser-policies"
    );
    assert_eq!(
        CHROMEOS_MOBILE_OS_EOL.id,
        "google-workspace.chromeos-mobile-os-eol"
    );
    assert_eq!(
        CHROME_BROWSER_VERSION_EXTENSIONS.id,
        "google-workspace.chrome-browser-version-extensions"
    );
}

#[test]
fn large_failing_device_fleet_stays_within_export_limit_and_still_replays() {
    let past_aue = at("2025-01-01T00:00:00Z").timestamp_millis().to_string();
    let chromeos: Vec<ChromeOsDevice> = (0..500)
        .map(|i| ChromeOsDevice {
            device_id: format!("cb-expired-{i:04}"),
            status: Some("ACTIVE".to_owned()),
            last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
            os_version: Some("120.0.1.0".to_owned()),
            platform_version: None,
            auto_update_through: None,
            auto_update_expiration: Some(past_aue.clone()),
            support_end_date: None,
            org_unit_path: Some("/".to_owned()),
        })
        .collect();
    let mut reading = passing_reading();
    reading.devices.chromeos = Ok(chromeos);
    let granted = all_scopes();
    let [_, device_result, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(device_result.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &device_result));
    assert!(
        device_result
            .observations()
            .iter()
            .any(|o| o.key == "items-not-listed")
    );
    assert_eq!(replay(&device_result), Outcome::Failed);
}

fn assert_unique_observation_keys(result: &CheckResult) {
    let mut seen = BTreeSet::new();
    for obs in result.observations() {
        assert!(
            seen.insert(obs.key.as_str()),
            "duplicate observation key '{}' in rule {}",
            obs.key,
            result.collection().rule.id
        );
    }
}

fn verify_export_judged(result: &CheckResult) -> Outcome {
    let bundle = portable::export("northwind", result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(
        portable::fits("northwind", result),
        "{} export exceeded portable::MAX_BYTES ({} bytes)",
        result.collection().rule.id,
        bytes.len()
    );
    portable::verify_judged(bytes.as_slice(), &digest(&bytes), RULES, &JUDGES)
        .unwrap()
        .outcome
}

fn synthetic_extension_id(index: usize) -> String {
    let mut id = String::with_capacity(32);
    id.push_str("cccccccccccccccccccccccc");
    for shift in (0..8).rev() {
        let nibble = ((index >> (shift * 4)) & 0x0f) as u8;
        id.push((b'a' + nibble) as char);
    }
    id
}

#[test]
fn flagged_app_multiple_install_rows_emit_unique_observation_keys() {
    let granted = all_scopes();
    let mut reading = passing_reading();
    reading
        .chrome_reports
        .as_mut()
        .unwrap()
        .installed_apps
        .extend([
            InstalledAppReport {
                app_id: BAD_EXT_ID.to_owned(),
                app_type: Some("EXTENSION".to_owned()),
                app_install_type: Some("ADMIN".to_owned()),
                app_source: Some("CHROME_WEBSTORE".to_owned()),
                display_name: Some("Unsupported Extension".to_owned()),
                browser_device_count: 5,
                os_user_count: 0,
                profile_count: 0,
                disabled: false,
            },
            InstalledAppReport {
                app_id: BAD_EXT_ID.to_owned(),
                app_type: Some("EXTENSION".to_owned()),
                app_install_type: Some("NORMAL".to_owned()),
                app_source: Some("CHROME_WEBSTORE".to_owned()),
                display_name: Some("Unsupported Extension".to_owned()),
                browser_device_count: 3,
                os_user_count: 0,
                profile_count: 0,
                disabled: false,
            },
        ]);

    let [_, _, reports] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(reports.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&reports);
    let expected_key = format!("app-flagged-{BAD_EXT_ID}");
    let flagged: Vec<_> = reports
        .observations()
        .iter()
        .filter(|obs| obs.key == expected_key)
        .collect();
    assert_eq!(flagged.len(), 1);
    assert!(
        flagged[0].detail.contains("8 active installs"),
        "{}",
        flagged[0].detail
    );
    assert_eq!(verify_export_judged(&reports), Outcome::Failed);
}

#[test]
fn mobile_devices_sharing_device_id_emit_unique_observation_keys() {
    let granted = all_scopes();
    let mut reading = passing_reading();
    reading.devices.mobile = Ok(vec![
        MobileDevice {
            resource_id: "res-fail-1".to_owned(),
            device_id: Some("shared-hw-fail".to_owned()),
            status: Some("APPROVED".to_owned()),
            last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
            os: Some("Android 12".to_owned()),
            release_version: Some("12".to_owned()),
            build_number: None,
            security_patch_level: None,
            device_type: Some("ANDROID".to_owned()),
        },
        MobileDevice {
            resource_id: "res-fail-2".to_owned(),
            device_id: Some("shared-hw-fail".to_owned()),
            status: Some("APPROVED".to_owned()),
            last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
            os: Some("Android 13".to_owned()),
            release_version: Some("13".to_owned()),
            build_number: None,
            security_patch_level: None,
            device_type: Some("ANDROID".to_owned()),
        },
        MobileDevice {
            resource_id: "res-gap-1".to_owned(),
            device_id: Some("shared-hw-gap".to_owned()),
            status: Some("APPROVED".to_owned()),
            last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
            os: None,
            release_version: None,
            build_number: None,
            security_patch_level: None,
            device_type: Some("ANDROID".to_owned()),
        },
        MobileDevice {
            resource_id: "res-gap-2".to_owned(),
            device_id: Some("shared-hw-gap".to_owned()),
            status: Some("APPROVED".to_owned()),
            last_sync: None,
            os: Some("Android 15".to_owned()),
            release_version: Some("15".to_owned()),
            build_number: None,
            security_patch_level: None,
            device_type: Some("ANDROID".to_owned()),
        },
    ]);

    let [_, device_result, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(device_result.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&device_result);
    let keys: BTreeSet<&str> = device_result
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert!(keys.contains("device-fail-mobile-res-fail-1"), "{keys:?}");
    assert!(keys.contains("device-fail-mobile-res-fail-2"), "{keys:?}");
    assert!(keys.contains("device-gap-mobile-res-gap-1"), "{keys:?}");
    assert!(keys.contains("device-gap-mobile-res-gap-2"), "{keys:?}");
    assert_eq!(verify_export_judged(&device_result), Outcome::Failed);
}

#[test]
fn out_of_range_chromeos_os_version_replays_offline_consistently() {
    let granted = all_scopes();
    for raw_version in ["15329.59.0", "132.10000.0"] {
        let mut reading = passing_reading();
        reading.devices.chromeos.as_mut().unwrap()[0].os_version = Some(raw_version.to_owned());
        let [_, device_result, _] = results(&run(&granted), &reading, &configured_settings());
        assert_eq!(
            device_result.outcome(),
            Outcome::InsufficientEvidence,
            "out-of-range version '{raw_version}' must degrade consistently as unparseable telemetry"
        );
        assert_unique_observation_keys(&device_result);
        assert_eq!(
            verify_export_judged(&device_result),
            Outcome::InsufficientEvidence,
            "out-of-range version '{raw_version}' must replay offline"
        );
    }
}

#[test]
fn many_org_units_with_many_policies_fit_export_and_verify_judged() {
    let granted = all_scopes();
    let base_policies = passing_reading()
        .chrome_policies
        .unwrap()
        .org_units
        .into_iter()
        .next()
        .unwrap()
        .policies;
    let org_units: Vec<OuPolicies> = (0..25)
        .map(|ou_idx| {
            let ou_id = format!("03phou{ou_idx:02}");
            let mut ou_policies: Vec<ResolvedPolicy> = base_policies
                .iter()
                .cloned()
                .map(|mut p| {
                    p.target_resource = format!("orgunits/{ou_id}");
                    p.source_resource = Some(format!("orgunits/{ou_id}"));
                    p
                })
                .collect();
            for policy_idx in 0..65 {
                ou_policies.push(policy(
                    &ou_id,
                    &format!("chrome.users.BaselineHardeningPolicy{policy_idx:02}"),
                    json!({ "enabled": true }),
                ));
            }
            OuPolicies {
                org_unit: OrgUnit {
                    org_unit_id: ou_id,
                    org_unit_path: format!("/Department{ou_idx:02}"),
                    name: Some(format!("Department {ou_idx:02}")),
                },
                policies: ou_policies,
            }
        })
        .collect();
    let mut reading = passing_reading();
    reading.chrome_policies = Ok(ChromePolicySnapshot { org_units });

    let [policies, _, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(policies.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&policies);
    let doc = policies.document().unwrap();
    assert_eq!(doc["judged"]["schemas"].as_array().unwrap().len(), 70);
    assert_eq!(doc["judged"]["extensions"].as_array().unwrap().len(), 1);
    assert_eq!(
        doc["judged"]["orgUnits"][0]["mandatorySchemas"]
            .as_array()
            .unwrap()
            .len(),
        70
    );
    assert_eq!(verify_export_judged(&policies), Outcome::Passed);

    // Also verify failing replay when an operator-required baseline schema is missing on 1 of 25 OUs.
    let mut failing_reading = reading;
    failing_reading.chrome_policies.as_mut().unwrap().org_units[24]
        .policies
        .retain(|p| p.policy_schema != "chrome.users.BaselineHardeningPolicy64");
    let mut settings = configured_settings();
    settings.chrome_policies = settings.chrome_policies.with(
        REQUIRED_POLICY_SCHEMAS.key,
        Value::Names {
            names: vec!["chrome.users.BaselineHardeningPolicy64".to_owned()],
        },
    );
    let [failing_policies, _, _] = results(&run(&granted), &failing_reading, &settings);
    assert_eq!(failing_policies.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&failing_policies);
    assert_eq!(verify_export_judged(&failing_policies), Outcome::Failed);
}

#[test]
fn large_chrome_extension_catalog_fits_export_and_verify_judged() {
    let granted = all_scopes();
    let installed_apps: Vec<InstalledAppReport> = (0..1900)
        .map(|i| InstalledAppReport {
            app_id: synthetic_extension_id(i),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("NORMAL".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some(format!("Extension {i}")),
            browser_device_count: 1,
            os_user_count: 0,
            profile_count: 0,
            disabled: false,
        })
        .collect();
    let mut reading = passing_reading();
    reading.chrome_reports.as_mut().unwrap().installed_apps = installed_apps;

    let [_, _, reports] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(reports.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&reports);
    assert_eq!(verify_export_judged(&reports), Outcome::Passed);

    // Adding a flagged unsupported extension among 1,900 active extensions still fits and replays Failed.
    reading
        .chrome_reports
        .as_mut()
        .unwrap()
        .installed_apps
        .push(InstalledAppReport {
            app_id: BAD_EXT_ID.to_owned(),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("NORMAL".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some("Flagged Extension".to_owned()),
            browser_device_count: 0,
            os_user_count: 0,
            profile_count: 7,
            disabled: false,
        });
    let [_, _, failing_reports] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(failing_reports.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&failing_reports);
    assert_eq!(verify_export_judged(&failing_reports), Outcome::Failed);
}

#[test]
fn profile_only_and_disabled_flagged_extensions_fail_with_disabled_note_and_replay() {
    let granted = all_scopes();
    let mut reading = passing_reading();
    reading
        .chrome_reports
        .as_mut()
        .unwrap()
        .installed_apps
        .push(InstalledAppReport {
            app_id: BAD_EXT_ID.to_owned(),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("NORMAL".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some("Disabled Profile Extension".to_owned()),
            browser_device_count: 0,
            os_user_count: 0,
            profile_count: 15,
            disabled: true,
        });

    let [_, _, reports] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(reports.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&reports);
    let obs = reports
        .observations()
        .iter()
        .find(|o| o.key == format!("app-flagged-{BAD_EXT_ID}"))
        .expect("flagged observation");
    assert!(obs.detail.contains("15 active installs"), "{}", obs.detail);
    assert!(obs.detail.contains("disabled"), "{}", obs.detail);
    assert_eq!(verify_export_judged(&reports), Outcome::Failed);

    // Mixed disabled + enabled rows for the same app_id still produce one aggregated observation.
    reading
        .chrome_reports
        .as_mut()
        .unwrap()
        .installed_apps
        .push(InstalledAppReport {
            app_id: BAD_EXT_ID.to_owned(),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("ADMIN".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some("Disabled Profile Extension".to_owned()),
            browser_device_count: 5,
            os_user_count: 0,
            profile_count: 0,
            disabled: false,
        });
    let [_, _, mixed] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(mixed.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&mixed);
    let mixed_obs = mixed
        .observations()
        .iter()
        .find(|o| o.key == format!("app-flagged-{BAD_EXT_ID}"))
        .expect("aggregated flagged observation");
    assert!(
        mixed_obs.detail.contains("20 active installs") && mixed_obs.detail.contains("15 disabled"),
        "{}",
        mixed_obs.detail
    );
    assert_eq!(verify_export_judged(&mixed), Outcome::Failed);
}

#[test]
fn auto_update_through_inclusive_date_and_future_last_sync_replay_consistently() {
    let granted = all_scopes();

    // 1. autoUpdateThrough (inclusive date-only on finished_at day 2026-12-06) overrides expired
    // legacy autoUpdateExpiration (283-29 + 283-36).
    let mut reading = passing_reading();
    let cb = &mut reading.devices.chromeos.as_mut().unwrap()[0];
    cb.auto_update_expiration = Some(at("2025-01-01T00:00:00Z").timestamp_millis().to_string());
    cb.auto_update_through = Some("2026-12-06".to_owned());
    let [_, device_result, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(device_result.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&device_result);
    assert_eq!(verify_export_judged(&device_result), Outcome::Passed);

    // 2. Date-only autoUpdateThrough on the prior day (2026-12-05) fails and replays Failed.
    reading.devices.chromeos.as_mut().unwrap()[0].auto_update_through =
        Some("2026-12-05".to_owned());
    let [_, expired_result, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(expired_result.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&expired_result);
    assert_eq!(verify_export_judged(&expired_result), Outcome::Failed);

    // 3. Future lastSync is rejected as a telemetry gap and replays InsufficientEvidence (283-36).
    let mut future_reading = passing_reading();
    future_reading.devices.chromeos.as_mut().unwrap()[0].last_sync =
        Some("2099-01-01T00:00:00Z".to_owned());
    let [_, future_result, _] = results(&run(&granted), &future_reading, &configured_settings());
    assert_eq!(future_result.outcome(), Outcome::InsufficientEvidence);
    assert_unique_observation_keys(&future_result);
    assert_eq!(
        verify_export_judged(&future_result),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn chromeos_mobile_os_eol_partial_supported_os_releases_records_blocking_setting() {
    let granted = all_scopes();
    let mut settings = configured_settings();
    settings.device_os_eol = Settings::defaults(PARAMETERS[1].parameters)
        .with(
            SUPPORTED_OS_RELEASES.key,
            Value::Names {
                names: vec!["chromeos:132".to_owned()],
            },
        )
        .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 7 });

    // passing_reading() has an active ChromeOS 132 device and an active Android 15 mobile device.
    let [_, device_result, _] = results(&run(&granted), &passing_reading(), &settings);
    assert_eq!(device_result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        device_result.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        device_result.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        device_result.blocking_settings(),
        [SUPPORTED_OS_RELEASES.key]
    );
    assert_eq!(
        verify_export_judged(&device_result),
        Outcome::InsufficientEvidence
    );
}
