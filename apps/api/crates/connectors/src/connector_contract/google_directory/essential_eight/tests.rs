use open_compliance_core::canonical_json::hex_lower;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    EssentialEightReading, SCOPES,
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
    AD_BLOCKER_EXTENSION_IDS, CHROME_BROWSER_POLICIES, CHROME_BROWSER_VERSION_EXTENSIONS,
    CHROME_SUPPORT_DATE_OVERRIDES, CHROMEOS_MOBILE_OS_EOL, CHROMEOS_MOBILE_OS_RELEASE_CURRENCY,
    EssentialEightTestSettings, JUDGES, MAX_SYNC_AGE_DAYS, OS_SUPPORT_DATE_OVERRIDES, PARAMETERS,
    REQUIRED_POLICY_SCHEMAS, RULES, UNSUPPORTED_EXTENSION_IDS, results,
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

    // A second device whose status Google left out may be in use, so neither device rule passes.
    let mut reading = passing_reading();
    let listed = reading.devices.chromeos.as_mut().unwrap();
    let mut unstated = listed[0].clone();
    unstated.device_id = "cb-2".to_owned();
    unstated.status = None;
    listed.push(unstated);
    for result in results(&run(&granted), &reading, &configured_settings()) {
        let id = result.collection().rule.id;
        let expected = if id.contains("chromeos-mobile") {
            Outcome::InsufficientEvidence
        } else {
            Outcome::Passed
        };
        assert_eq!(result.outcome(), expected, "{id}");
        assert_eq!(replay(&result), expected, "{id}");
    }

    // ChromeOS 160 reaches Stable on 2027-01-06: from that day 156 is no longer latest or previous.
    for (day, version, expected) in [
        ("2027-01-05", "156", Outcome::Passed),
        ("2027-01-05", "160", Outcome::InsufficientEvidence),
        ("2027-01-06", "156", Outcome::Failed),
        ("2027-01-06", "158", Outcome::Passed),
        ("2027-01-06", "160", Outcome::Passed),
    ] {
        let finished_at = at(&format!("{day}T10:00:05Z"));
        let mut reading = passing_reading();
        let chromeos = &mut reading.devices.chromeos.as_mut().unwrap()[0];
        chromeos.os_version = Some(format!("{version}.0.1.1"));
        chromeos.last_sync = Some(format!("{day}T10:00:00Z"));
        reading.devices.mobile.as_mut().unwrap()[0].last_sync = Some(format!("{day}T10:00:00Z"));
        let run = Run {
            started_at: finished_at,
            finished_at,
            ..run(&granted)
        };
        let [_, _, _, currency] = results(&run, &reading, &configured_settings());
        assert_eq!(currency.outcome(), expected, "{version} on {day}");
        assert_eq!(replay(&currency), expected, "{version} on {day}");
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
    let [_, expired, _, _] = results(&run(&granted), &reading, &configured_settings());
    assert_eq!(expired.failing_resources()[0].id, "chromeos/cb-1");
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
    let [policies, support, apps, currency] = out;
    assert_eq!(policies.failing_resources()[0].id, "orgUnits/03phroot");
    // Android 15 has no published support date, but its release currency is known.
    assert!(support.failing_resources().is_empty());
    assert_eq!(currency.failing_resources()[0].id, "mobile/m-1");
    assert_eq!(
        apps.failing_resources()[0].id,
        format!("chrome-app/{BAD_EXT_ID}")
    );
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
