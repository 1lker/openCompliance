use open_compliance_core::canonical_json::hex_lower;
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
    CHROME_BROWSER_VERSION_EXTENSIONS_V1, CHROME_SUPPORT_DATE_OVERRIDES, CHROMEOS_MOBILE_OS_EOL,
    CHROMEOS_MOBILE_OS_EOL_V1, CHROMEOS_MOBILE_OS_RELEASE_CURRENCY, EssentialEightTestSettings,
    HISTORICAL_JUDGES, HISTORICAL_RULES, JUDGES, MAX_SYNC_AGE_DAYS, OS_RELEASE_CURRENCY_OVERRIDES,
    OS_SUPPORT_DATE_OVERRIDES, PARAMETERS, REQUIRED_POLICY_SCHEMAS, RULES,
    UNSUPPORTED_EXTENSION_IDS, results, valid_gws_chrome_override_entry,
    valid_gws_os_currency_override_entry, valid_gws_os_override_entry,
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
                os_version: Some("158.0.8127.123".to_owned()),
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
                os: Some("Android 16".to_owned()),
                release_version: Some("16".to_owned()),
                build_number: None,
                security_patch_level: None,
                device_type: Some("ANDROID".to_owned()),
            }]),
        },
        chrome_reports: Ok(ChromeReportsSnapshot {
            browser_versions: vec![BrowserVersionReport {
                version: "159.0.7890.10".to_owned(),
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
                OS_SUPPORT_DATE_OVERRIDES.key,
                Value::Names {
                    names: vec!["android:16=2028-06-01".to_owned()],
                },
            )
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
        chrome_reports: Settings::defaults(PARAMETERS[2].parameters).with(
            UNSUPPORTED_EXTENSION_IDS.key,
            Value::Names {
                names: vec![BAD_EXT_ID.to_owned()],
            },
        ),
        device_os_currency: Settings::defaults(PARAMETERS[3].parameters)
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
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
        check_id: format!(
            "{}-{}",
            result.collection().rule.check_prefix,
            hex_lower(digest)
        ),
        record: document,
    }
}

#[test]
fn catalog_entries_match_rules_and_have_no_invented_defaults() {
    assert_eq!(CATALOG.len(), 4);
    assert_eq!(RULES.len(), 4);
    assert_eq!(PARAMETERS.len(), 4);
    assert_eq!(JUDGES.len(), 4);
    assert_eq!(HISTORICAL_RULES.len(), 2);
    assert_eq!(HISTORICAL_JUDGES.len(), 2);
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
    assert!(valid_gws_os_override_entry("chromeos:159=2027-01-05"));
    assert!(valid_gws_os_override_entry("android:16=2028-06-01"));
    assert!(!valid_gws_os_override_entry("windows:11=2028-06-01"));
    assert!(valid_gws_os_currency_override_entry(
        "chromeos:150=previous"
    ));
    assert!(!valid_gws_os_currency_override_entry(
        "chromeos:150=current"
    ));
    assert!(valid_gws_chrome_override_entry("chrome:157=2027-03-01"));
    assert!(valid_gws_chrome_override_entry("157=2027-03-01"));
    assert!(!valid_gws_chrome_override_entry("chrome:0157=2027-03-01"));
    assert!(!valid_gws_chrome_override_entry("firefox:157=2027-03-01"));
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
    let expected_blocking: [&[&str]; 4] = [
        &[AD_BLOCKER_EXTENSION_IDS.key, REQUIRED_POLICY_SCHEMAS.key],
        &[MAX_SYNC_AGE_DAYS.key],
        &[UNSUPPORTED_EXTENSION_IDS.key],
        &[MAX_SYNC_AGE_DAYS.key],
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
    // 2. Devices: ChromeOS past autoUpdateExpiration (ISM-1501) and Android 15 (ISM-1407)
    reading.devices.chromeos.as_mut().unwrap()[0].auto_update_expiration =
        Some(at("2026-01-01T00:00:00Z").timestamp_millis().to_string());
    reading.devices.mobile.as_mut().unwrap()[0].os = Some("Android 15".to_owned());
    reading.devices.mobile.as_mut().unwrap()[0].release_version = Some("15".to_owned());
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
        (&out[3], CHROMEOS_DEVICES_SCOPE),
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
        (&out[3], MOBILE_DEVICES_SCOPE),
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
    let [_, device_result, _, _] = results(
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
    let [policies, devices, reports, device_currency] =
        results(&run(&granted), &passing_reading(), &configured_settings());

    // 1. Forging outcome from passed to failed is rejected.
    for result in [&policies, &devices, &reports, &device_currency] {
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
    assert_eq!(
        CHROMEOS_MOBILE_OS_RELEASE_CURRENCY.id,
        "google-workspace.chromeos-mobile-os-release-currency"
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
    let [_, device_result, _, _] = results(&run(&granted), &reading, &configured_settings());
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

#[test]
fn oversized_chrome_report_trims_provenance_before_flagged_apps_and_replays() {
    let mut reading = passing_reading();
    // Emit 280 distinct supported Chrome browser majors (via overrides) so browser-provenance-*
    // rows alone push the bundle past 64 KiB, alongside an EOL browser (`browser-unsupported-*`)
    // and an unparseable version (`version-unparseable-*`) that both sort lexicographically AFTER
    // `browser-provenance-*`, plus a flagged unsupported extension (`app-flagged-*`). Removing
    // `trimmable_provenance` priority from `within_export` drops the tail failure observations.
    let mut chrome_versions = Vec::new();
    let mut override_entries = Vec::new();
    for major in 200..480 {
        chrome_versions.push(BrowserVersionReport {
            version: format!("{major}.0.0.1"),
            channel: Some("STABLE".to_owned()),
            count: 5,
            system: Some("SYSTEM_MAC".to_owned()),
            device_os_version: None,
        });
        override_entries.push(format!("chrome:{major}=2029-12-31"));
    }
    chrome_versions.push(BrowserVersionReport {
        version: "120.0.0.1".to_owned(),
        channel: Some("STABLE".to_owned()),
        count: 2,
        system: Some("SYSTEM_MAC".to_owned()),
        device_os_version: None,
    });
    chrome_versions.push(BrowserVersionReport {
        version: "not-a-version".to_owned(),
        channel: Some("STABLE".to_owned()),
        count: 1,
        system: Some("SYSTEM_MAC".to_owned()),
        device_os_version: None,
    });
    reading.chrome_reports = Ok(ChromeReportsSnapshot {
        browser_versions: chrome_versions,
        installed_apps: vec![InstalledAppReport {
            app_id: BAD_EXT_ID.to_owned(),
            app_type: Some("EXTENSION".to_owned()),
            app_install_type: Some("ADMIN".to_owned()),
            app_source: Some("CHROME_WEBSTORE".to_owned()),
            display_name: Some("Unsupported Tail Extension".to_owned()),
            browser_device_count: 3,
            os_user_count: 0,
            profile_count: 0,
            disabled: false,
        }],
    });
    let mut settings = configured_settings();
    settings.chrome_reports = Settings::defaults(PARAMETERS[2].parameters)
        .with(
            CHROME_SUPPORT_DATE_OVERRIDES.key,
            Value::Names {
                names: override_entries,
            },
        )
        .with(
            UNSUPPORTED_EXTENSION_IDS.key,
            Value::Names {
                names: vec![BAD_EXT_ID.to_owned()],
            },
        );
    let granted = all_scopes();
    let [_, _, chrome_result, _] = results(&run(&granted), &reading, &settings);
    assert_eq!(chrome_result.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &chrome_result));
    assert!(
        chrome_result
            .observations()
            .iter()
            .any(|o| o.key == "items-not-listed"),
        "oversized Chrome report must trim provenance rows and record items-not-listed"
    );
    assert!(
        chrome_result
            .observations()
            .iter()
            .any(|o| o.key.starts_with("app-flagged-")),
        "app-flagged-* failure observation must survive ahead of browser-provenance-*"
    );
    assert!(
        chrome_result
            .observations()
            .iter()
            .any(|o| o.key.starts_with("browser-unsupported-")),
        "browser-unsupported-* failure observation (sorting after browser-provenance-*) must survive trimming"
    );
    assert!(
        chrome_result
            .observations()
            .iter()
            .any(|o| o.key.starts_with("version-unparseable-")),
        "version-unparseable-* gap observation (sorting after browser-provenance-*) must survive trimming"
    );
    assert!(
        chrome_result
            .observations()
            .iter()
            .filter(|o| o.key.starts_with("browser-provenance-"))
            .count()
            < 280,
        "browser-provenance-* rows must be trimmed first"
    );
    assert_eq!(replay(&chrome_result), Outcome::Failed);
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

    let [_, _, reports, _] = results(&run(&granted), &reading, &configured_settings());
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
            os: Some("Android 16".to_owned()),
            release_version: Some("16".to_owned()),
            build_number: None,
            security_patch_level: None,
            device_type: Some("ANDROID".to_owned()),
        },
    ]);

    let mut settings = configured_settings();
    settings.device_os_eol = settings.device_os_eol.with(
        OS_SUPPORT_DATE_OVERRIDES.key,
        Value::Names {
            names: vec![
                "android:12=2025-03-31".to_owned(),
                "android:13=2026-03-31".to_owned(),
                "android:16=2028-06-01".to_owned(),
            ],
        },
    );
    let [_, device_result, _, currency_result] = results(&run(&granted), &reading, &settings);
    for res in [&device_result, &currency_result] {
        assert_eq!(res.outcome(), Outcome::Failed);
        assert_unique_observation_keys(res);
        let keys: BTreeSet<&str> = res
            .observations()
            .iter()
            .map(|obs| obs.key.as_str())
            .collect();
        assert!(keys.contains("device-fail-mobile-res-fail-1"), "{keys:?}");
        assert!(keys.contains("device-fail-mobile-res-fail-2"), "{keys:?}");
        assert!(keys.contains("device-gap-mobile-res-gap-1"), "{keys:?}");
        assert!(keys.contains("device-gap-mobile-res-gap-2"), "{keys:?}");
        assert_eq!(verify_export_judged(res), Outcome::Failed);
    }
}

#[test]
fn out_of_range_chromeos_os_version_replays_offline_consistently() {
    let granted = all_scopes();
    for raw_version in ["15329.59.0", "132.10000.0"] {
        let mut reading = passing_reading();
        reading.devices.chromeos.as_mut().unwrap()[0].os_version = Some(raw_version.to_owned());
        let [_, device_result, _, _] = results(&run(&granted), &reading, &configured_settings());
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

    let [policies, _, _, _] = results(&run(&granted), &reading, &configured_settings());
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
    let [failing_policies, _, _, _] = results(&run(&granted), &failing_reading, &settings);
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

    let [_, _, reports, _] = results(&run(&granted), &reading, &configured_settings());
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
    let [_, _, failing_reports, _] = results(&run(&granted), &reading, &configured_settings());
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

    let [_, _, reports, _] = results(&run(&granted), &reading, &configured_settings());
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
    let [_, _, mixed, _] = results(&run(&granted), &reading, &configured_settings());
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
    let [_, device_result, _, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(device_result.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&device_result);
    assert_eq!(verify_export_judged(&device_result), Outcome::Passed);

    // 2. Date-only autoUpdateThrough on the prior day (2026-12-05) fails and replays Failed.
    reading.devices.chromeos.as_mut().unwrap()[0].auto_update_through =
        Some("2026-12-05".to_owned());
    let [_, expired_result, _, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(expired_result.outcome(), Outcome::Failed);
    assert_unique_observation_keys(&expired_result);
    assert_eq!(verify_export_judged(&expired_result), Outcome::Failed);

    // 3. Future lastSync is rejected as a telemetry gap and replays InsufficientEvidence (283-36).
    let mut future_reading = passing_reading();
    future_reading.devices.chromeos.as_mut().unwrap()[0].last_sync =
        Some("2099-01-01T00:00:00Z".to_owned());
    let [_, future_result, _, _] = results(&run(&granted), &future_reading, &configured_settings());
    assert_eq!(future_result.outcome(), Outcome::InsufficientEvidence);
    assert_unique_observation_keys(&future_result);
    assert_eq!(
        verify_export_judged(&future_result),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn ian_546_google_workspace_lifecycle_catalog_ism_1407_split_and_v1_replay() {
    let granted = all_scopes();
    let sync_only_settings = EssentialEightTestSettings {
        chrome_policies: configured_settings().chrome_policies,
        device_os_eol: Settings::defaults(PARAMETERS[1].parameters)
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
        chrome_reports: Settings::defaults(PARAMETERS[2].parameters).with(
            UNSUPPORTED_EXTENSION_IDS.key,
            Value::Names { names: vec![] },
        ),
        device_os_currency: Settings::defaults(PARAMETERS[3].parameters)
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
    };

    // 1. ChromeOS M150 LTS (EOS 2027-03-23, Older than N=159/N-1=158) with no mobile devices:
    //    PASSES ISM-1501 (vendor-supported) while FAILING ISM-1407 (older than N / N-1)!
    let mut lts_reading = passing_reading();
    lts_reading.devices.chromeos.as_mut().unwrap()[0].os_version = Some("150.0.7000.12".to_owned());
    lts_reading.devices.mobile = Ok(vec![]);
    let [_, lts_eol, _, lts_currency] = results(&run(&granted), &lts_reading, &sync_only_settings);
    assert_eq!(
        lts_eol.outcome(),
        Outcome::Passed,
        "ChromeOS M150 LTS passes ISM-1501"
    );
    assert_unique_observation_keys(&lts_eol);
    assert!(
        lts_eol.observations().iter().any(|o| {
            o.key == "device-os-provenance-chromeos-150.0" && o.detail.contains("lifecycle catalog")
        }),
        "passing ISM-1501 check must record lifecycle catalog provenance"
    );
    assert_eq!(verify_export_judged(&lts_eol), Outcome::Passed);
    assert_eq!(
        lts_currency.outcome(),
        Outcome::Failed,
        "ChromeOS M150 LTS fails ISM-1407"
    );
    assert_eq!(verify_export_judged(&lts_currency), Outcome::Failed);

    // Release-currency override on ChromeOS M150 flips ISM-1407 to Passed and replays cleanly.
    let mut lts_ovr = EssentialEightTestSettings {
        chrome_policies: configured_settings().chrome_policies,
        device_os_eol: Settings::defaults(PARAMETERS[1].parameters)
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
        chrome_reports: configured_settings().chrome_reports,
        device_os_currency: Settings::defaults(PARAMETERS[3].parameters)
            .with(
                OS_RELEASE_CURRENCY_OVERRIDES.key,
                Value::Names {
                    names: vec!["chromeos:150=previous".to_owned()],
                },
            )
            .with(MAX_SYNC_AGE_DAYS.key, Value::Days { days: 14 }),
    };
    let [_, _, _, lts_curr_ovr] = results(&run(&granted), &lts_reading, &lts_ovr);
    assert_eq!(lts_curr_ovr.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&lts_curr_ovr);
    assert!(
        lts_curr_ovr.observations().iter().any(|o| {
            o.key == "device-os-provenance-chromeos-150.0"
                && o.detail.contains("release_currency_overrides")
        }),
        "passing ISM-1407 override must record workspace override provenance"
    );
    assert_eq!(verify_export_judged(&lts_curr_ovr), Outcome::Passed);

    // Tampering release_currency_overrides back to older on a Passed bundle is rejected by Judge!
    let tampered_curr = edited(&lts_curr_ovr, |doc| {
        doc["settings"][0]["value"]["names"] = json!(["chromeos:150=older"]);
    });
    assert!(tampered_curr.replay_judged(RULES, &JUDGES).is_err());

    // 2. ChromeOS M158 + Android 16 + iOS 26 (no overrides):
    //    ISM-1501 returns InsufficientEvidence (Android/iOS have no published fixed EOS date),
    //    while ISM-1407 PASSES (all three are Latest or Previous)!
    let mut mixed_mobile = passing_reading();
    mixed_mobile
        .devices
        .mobile
        .as_mut()
        .unwrap()
        .push(MobileDevice {
            resource_id: "m-ios".to_owned(),
            device_id: Some("m-ios".to_owned()),
            status: Some("APPROVED".to_owned()),
            last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
            os: Some("iOS 26.2".to_owned()),
            release_version: Some("26.2".to_owned()),
            build_number: None,
            security_patch_level: None,
            device_type: Some("IOS_SYNC".to_owned()),
        });
    let [_, mobile_eol, _, mobile_curr] =
        results(&run(&granted), &mixed_mobile, &sync_only_settings);
    assert_eq!(mobile_eol.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        verify_export_judged(&mobile_eol),
        Outcome::InsufficientEvidence
    );
    assert_eq!(mobile_curr.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&mobile_curr);
    assert!(
        mobile_curr.observations().iter().any(|o| {
            o.key == "device-os-provenance-ios-26.2" && o.detail.contains("lifecycle catalog")
        }),
        "passing ISM-1407 mobile check must record lifecycle catalog provenance"
    );
    assert_eq!(verify_export_judged(&mobile_curr), Outcome::Passed);

    // 3. Hardware AUE expiration fails ISM-1501 ONLY and does NOT fail ISM-1407 (when OS is M158)!
    let mut aue_expired = passing_reading();
    aue_expired.devices.chromeos.as_mut().unwrap()[0].auto_update_expiration =
        Some(at("2025-01-01T00:00:00Z").timestamp_millis().to_string());
    let [_, aue_eol, _, aue_curr] = results(&run(&granted), &aue_expired, &configured_settings());
    assert_eq!(aue_eol.outcome(), Outcome::Failed);
    assert_eq!(aue_curr.outcome(), Outcome::Passed);

    // 4. Chrome browser catalog (ISM-1704):
    //    - M156 Extended Stable (EOS 2027-01-05) PASSES on 2026-12-06 with zero overrides.
    //    - M157 (EOS 2026-11-17) FAILS on 2026-12-06 with zero overrides.
    //    - Workspace override `chrome:157=2027-03-01` flips M157 to Passed (and tampering fails!).
    let mut chrome_156 = passing_reading();
    chrome_156.chrome_reports.as_mut().unwrap().browser_versions[0].version =
        "156.0.7500.40".to_owned();
    let [_, _, r156, _] = results(&run(&granted), &chrome_156, &sync_only_settings);
    assert_eq!(r156.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&r156);
    assert!(
        r156.observations()
            .iter()
            .any(|o| o.key == "browser-provenance-156" && o.detail.contains("lifecycle catalog")),
        "passing ISM-1704 Chrome check must record lifecycle catalog provenance"
    );
    assert_eq!(verify_export_judged(&r156), Outcome::Passed);

    let mut chrome_157 = passing_reading();
    chrome_157.chrome_reports.as_mut().unwrap().browser_versions[0].version =
        "157.0.7600.12".to_owned();
    let [_, _, r157_fail, _] = results(&run(&granted), &chrome_157, &sync_only_settings);
    assert_eq!(r157_fail.outcome(), Outcome::Failed);
    assert_eq!(verify_export_judged(&r157_fail), Outcome::Failed);

    lts_ovr.chrome_reports = Settings::defaults(PARAMETERS[2].parameters)
        .with(
            CHROME_SUPPORT_DATE_OVERRIDES.key,
            Value::Names {
                names: vec!["chrome:157=2027-03-01".to_owned()],
            },
        )
        .with(
            UNSUPPORTED_EXTENSION_IDS.key,
            Value::Names { names: vec![] },
        );
    let [_, _, r157_pass, _] = results(&run(&granted), &chrome_157, &lts_ovr);
    assert_eq!(r157_pass.outcome(), Outcome::Passed);
    assert_unique_observation_keys(&r157_pass);
    assert!(
        r157_pass.observations().iter().any(|o| {
            o.key == "browser-provenance-157" && o.detail.contains("support_date_overrides")
        }),
        "passing ISM-1704 Chrome override must record workspace override provenance"
    );
    assert_eq!(verify_export_judged(&r157_pass), Outcome::Passed);
    let tampered_chrome = edited(&r157_pass, |doc| {
        doc["settings"][0]["value"]["names"] = json!(["chrome:157=2026-01-01"]);
    });
    assert!(tampered_chrome.replay_judged(RULES, &JUDGES).is_err());

    // 5. Historical @1 bundles for BOTH device OS EOL and Chrome browser reports replay via
    //    HISTORICAL_RULES + HISTORICAL_JUDGES!
    let v1_device_bundle = edited(&lts_eol, |doc| {
        doc["rule"]["id"] = json!(CHROMEOS_MOBILE_OS_EOL_V1.id);
        doc["rule"]["version"] = json!(CHROMEOS_MOBILE_OS_EOL_V1.version);
        doc["outcome"] = json!("passed");
        doc["settings"] = json!([
            {
                "key": "supported_os_releases",
                "label": "Supported OS releases (N / N-1)",
                "state": "operator",
                "value": { "kind": "names", "names": ["chromeos:132"] }
            },
            {
                "key": "max_sync_age_days",
                "label": "Maximum device sync age",
                "state": "operator",
                "value": { "kind": "days", "days": 14 }
            }
        ]);
        doc["judged"] = json!({
            "chromeosRead": true,
            "mobileRead": true,
            "activeChromeos": 1,
            "activeMobile": 0,
            "expiredChromeos": 0,
            "missingTelemetry": 0,
            "oldestLastSync": "2026-12-05T10:00:00Z",
            "observedVersions": [{ "platform": "chrome_os", "major": 132, "minor": 0 }]
        });
    });
    assert_eq!(
        v1_device_bundle
            .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
            .expect("historical @1 Google Workspace device OS bundle must replay")
            .outcome,
        Outcome::Passed
    );
    // 349-15: Negative tampering on historical @1 Google Workspace device OS bundle must fail.
    let v1_device_tampered = edited(&lts_eol, |doc| {
        *doc = v1_device_bundle.record.clone();
        doc["settings"][0]["value"]["names"] = json!(["chromeos:133"]);
    });
    assert!(
        v1_device_tampered
            .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
            .is_err(),
        "tampering legacy supported_os_releases on @1 GWS device OS bundle must fail replay"
    );

    let v1_chrome_bundle = edited(&r156, |doc| {
        doc["rule"]["id"] = json!(CHROME_BROWSER_VERSION_EXTENSIONS_V1.id);
        doc["rule"]["version"] = json!(CHROME_BROWSER_VERSION_EXTENSIONS_V1.version);
        doc["outcome"] = json!("passed");
        doc["settings"] = json!([
            {
                "key": "supported_chrome_major_versions",
                "label": "Supported Chrome major versions",
                "state": "operator",
                "value": { "kind": "names", "names": ["131", "132"] }
            },
            {
                "key": "unsupported_extension_ids",
                "label": "Unsupported Chrome extensions",
                "state": "none"
            }
        ]);
        doc["judged"] = json!({
            "read": true,
            "totalActiveBrowsers": 25,
            "observedMajors": [132],
            "unparseableVersions": 0,
            "activeAppCount": 1,
            "activeExtensionCount": 1,
            "flashPlayerApps": 0,
            "countOverflow": false
        });
    });
    assert_eq!(
        v1_chrome_bundle
            .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
            .expect("historical @1 Google Workspace Chrome reports bundle must replay")
            .outcome,
        Outcome::Passed
    );
    // 349-15: Negative tampering on historical @1 Google Workspace Chrome reports bundle must fail.
    let v1_chrome_tampered = edited(&r156, |doc| {
        *doc = v1_chrome_bundle.record.clone();
        doc["settings"][0]["value"]["names"] = json!(["133"]);
    });
    assert!(
        v1_chrome_tampered
            .replay_judged(HISTORICAL_RULES, &HISTORICAL_JUDGES)
            .is_err(),
        "tampering legacy supported_chrome_major_versions on @1 GWS Chrome bundle must fail replay"
    );
}

#[test]
fn chromeos_mobile_os_rules_with_unset_max_sync_age_record_blocking_setting() {
    let granted = all_scopes();
    let mut settings = configured_settings();
    settings.device_os_eol = Settings::defaults(PARAMETERS[1].parameters).with(
        OS_SUPPORT_DATE_OVERRIDES.key,
        Value::Names {
            names: vec!["android:16=2028-06-01".to_owned()],
        },
    );
    settings.device_os_currency = Settings::defaults(PARAMETERS[3].parameters);

    let [_, device_eol, _, device_curr] = results(&run(&granted), &passing_reading(), &settings);
    for device_result in [device_eol, device_curr] {
        assert_eq!(device_result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            device_result.collection().coverage.state(),
            CoverageState::Partial
        );
        assert_eq!(
            device_result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(device_result.blocking_settings(), [MAX_SYNC_AGE_DAYS.key]);
        assert_eq!(
            verify_export_judged(&device_result),
            Outcome::InsufficientEvidence
        );
    }
}
