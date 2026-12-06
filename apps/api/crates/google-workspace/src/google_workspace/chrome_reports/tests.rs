use std::{
    collections::{BTreeSet, HashMap},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::get,
};
use serde_json::json;

use super::{
    BrowserVersionReport, InstalledAppReport, Parameters, Snapshot, evaluate,
    parse_chrome_major_version, valid_chrome_major_version,
};
use crate::google_workspace::{
    CHROME_REPORTS_SCOPE, Outcome, SourceError,
    constants::{
        ISM_1704_DEFAULT_SUPPORTED_CHROME_MAJOR_VERSIONS,
        ISM_1704_DEFAULT_UNSUPPORTED_EXTENSION_IDS,
    },
    tests::directory_serving,
};

const EXT_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const EXT_BAD: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn browser(version: &str, count: u64, channel: &str) -> BrowserVersionReport {
    BrowserVersionReport {
        version: version.to_owned(),
        channel: Some(channel.to_owned()),
        count,
        system: Some("SYSTEM_WINDOWS".to_owned()),
        device_os_version: Some("10.0.22631".to_owned()),
    }
}

fn extension(app_id: &str, name: &str, browser_devices: u64, os_users: u64) -> InstalledAppReport {
    InstalledAppReport {
        app_id: app_id.to_owned(),
        app_type: Some("EXTENSION".to_owned()),
        app_install_type: Some("ADMIN".to_owned()),
        app_source: Some("CHROME_WEBSTORE".to_owned()),
        display_name: Some(name.to_owned()),
        browser_device_count: browser_devices,
        os_user_count: os_users,
        profile_count: 0,
        disabled: false,
    }
}

fn params(supported_majors: &[u32], unsupported_exts: Option<&[&str]>) -> Parameters {
    Parameters {
        supported_chrome_major_versions: Some(supported_majors.iter().copied().collect()),
        unsupported_extension_ids: unsupported_exts
            .map(|ids| ids.iter().map(|id| id.to_ascii_lowercase()).collect()),
    }
}

#[test]
fn ism_constants_leave_chrome_version_and_extension_lists_unset() {
    assert!(ISM_1704_DEFAULT_SUPPORTED_CHROME_MAJOR_VERSIONS.is_none());
    assert!(ISM_1704_DEFAULT_UNSUPPORTED_EXTENSION_IDS.is_none());
}

#[test]
fn validates_and_parses_chrome_major_versions() {
    assert!(valid_chrome_major_version("132"));
    assert!(valid_chrome_major_version(" 131 "));
    assert!(!valid_chrome_major_version("0132"));
    assert!(!valid_chrome_major_version("001"));
    assert!(!valid_chrome_major_version("0"));
    assert!(!valid_chrome_major_version("10000"));
    assert!(!valid_chrome_major_version("132.0"));
    assert!(!valid_chrome_major_version("abc"));

    assert_eq!(parse_chrome_major_version("132.0.6834.154"), Some(132));
    assert_eq!(parse_chrome_major_version(" 131 "), Some(131));
    assert_eq!(parse_chrome_major_version("0.1.2"), None);
    assert_eq!(parse_chrome_major_version("unknown"), None);
}

#[test]
fn passes_when_all_active_browsers_meet_floor_and_no_flagged_extensions_are_installed() {
    let snapshot = Snapshot {
        browser_versions: vec![
            browser("132.0.6834.154", 40, "STABLE"),
            browser("131.0.6778.204", 10, "EXTENDED"),
            browser("133.0.6900.1", 2, "BETA"),
            // Zero active installs on an old version does not fail.
            browser("110.0.0.1", 0, "STABLE"),
        ],
        installed_apps: vec![
            extension(EXT_A, "Approved Extension", 42, 0),
            // Zero active installs on a flagged extension does not fail.
            extension(EXT_BAD, "Legacy Extension", 0, 0),
        ],
    };
    let eval = evaluate(&snapshot, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.total_active_browsers, 52);
    assert_eq!(eval.active_extension_count, 1);
    assert_eq!(eval.min_supported_major, Some(131));
    assert!(eval.unsupported_browsers.is_empty());
    assert!(eval.flagged_apps.is_empty());
}

#[test]
fn passes_with_zero_extensions_even_when_unsupported_extension_list_is_unset() {
    let snapshot = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![],
    };
    let eval = evaluate(&snapshot, &params(&[131, 132], None));
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(!eval.missing_unsupported_extensions_setting);
}

#[test]
fn fails_for_unsupported_chrome_version_flagged_extension_or_adobe_flash_player() {
    // 1. Outdated Chrome browser major version.
    let outdated = Snapshot {
        browser_versions: vec![
            browser("132.0.6834.154", 10, "STABLE"),
            browser("125.0.6422.142", 3, "STABLE"),
        ],
        installed_apps: vec![],
    };
    let eval = evaluate(&outdated, &params(&[131, 132], Some(&[])));
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.unsupported_browsers.len(), 1);
    assert_eq!(eval.unsupported_browsers[0].major, 125);
    assert_eq!(eval.unsupported_browsers[0].count, 3);

    // 2. Operator-flagged unsupported extension (case-insensitive ID match).
    let flagged_ext = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![extension(&EXT_BAD.to_ascii_uppercase(), "Old Ext", 2, 1)],
    };
    let eval = evaluate(&flagged_ext, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.flagged_apps.len(), 1);
    assert_eq!(eval.flagged_apps[0].installs, 3);
    assert!(!eval.flagged_apps[0].flash_player);

    // 3. Adobe Flash Player is globally EOL (ISM-1704) -> fails even with settings unset!
    let flash = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![extension(EXT_A, "Adobe Flash Player", 1, 0)],
    };
    let eval = evaluate(&flash, &Parameters::default());
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.flagged_apps.len(), 1);
    assert!(eval.flagged_apps[0].flash_player);
}

#[test]
fn insufficient_evidence_for_empty_fleet_unparseable_version_overflow_or_unset_settings() {
    // Empty browser inventory -> insufficient evidence.
    assert_eq!(
        evaluate(
            &Snapshot {
                browser_versions: vec![],
                installed_apps: vec![],
            },
            &params(&[131, 132], Some(&[])),
        )
        .outcome,
        Outcome::InsufficientEvidence
    );

    // Unset version floor -> insufficient evidence.
    let valid_snap = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![extension(EXT_A, "Safe Ext", 5, 0)],
    };
    let eval = evaluate(&valid_snap, &Parameters::default());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_version_floor_setting);
    assert!(eval.missing_unsupported_extensions_setting);

    // Empty version floor ("none") -> insufficient evidence.
    let empty_floor = Parameters {
        supported_chrome_major_versions: Some(BTreeSet::new()),
        unsupported_extension_ids: Some(BTreeSet::new()),
    };
    let eval = evaluate(&valid_snap, &empty_floor);
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_version_floor_setting);

    // Installed extensions present while unsupported_extension_ids unset -> insufficient evidence.
    let eval = evaluate(&valid_snap, &params(&[131, 132], None));
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_unsupported_extensions_setting);

    // Unparseable browser version string -> insufficient evidence.
    let bad_ver = Snapshot {
        browser_versions: vec![browser("corrupt-version", 4, "STABLE")],
        installed_apps: vec![],
    };
    let eval = evaluate(&bad_ver, &params(&[131, 132], Some(&[])));
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(eval.unparseable_versions, vec!["corrupt-version"]);

    // Checked arithmetic overflow on browser counts -> insufficient evidence (never wraps).
    let overflow = Snapshot {
        browser_versions: vec![
            browser("132.0.0.1", u64::MAX, "STABLE"),
            browser("132.0.0.2", 1, "STABLE"),
        ],
        installed_apps: vec![],
    };
    let eval = evaluate(&overflow, &params(&[131, 132], Some(&[])));
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.count_overflow);
}

#[tokio::test]
async fn collects_paginated_chrome_reports_parses_int64_strings_and_classifies_errors() {
    let limited = Arc::new(AtomicUsize::new(0));
    let limited_apps = limited.clone();
    let app = Router::new()
        .route(
            "/v1/customers/Cfixture/reports:countChromeVersions",
            get(
                async |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                    assert_eq!(headers["authorization"], "Bearer fixture-access");
                    assert_eq!(query["pageSize"], "100");
                    match query.get("pageToken").map(String::as_str) {
                        None => Json(json!({
                            "browserVersions": [{
                                "version": "132.0.6834.154",
                                "channel": "STABLE",
                                "count": "25",
                                "system": "SYSTEM_MAC"
                            }],
                            "nextPageToken": "p2"
                        }))
                        .into_response(),
                        Some("p2") => Json(json!({
                            "browserVersions": [{
                                "version": "131.0.6778.204",
                                "channel": "EXTENDED",
                                "count": 5,
                                "system": "SYSTEM_WINDOWS"
                            }]
                        }))
                        .into_response(),
                        _ => StatusCode::BAD_REQUEST.into_response(),
                    }
                },
            ),
        )
        .route(
            "/v1/customers/Cfixture/reports:countInstalledApps",
            get(move || {
                let limited_apps = limited_apps.clone();
                async move {
                    if limited_apps.fetch_add(1, Ordering::SeqCst) == 0 {
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    }
                    Json(json!({
                        "installedApps": [{
                            "appId": EXT_A,
                            "appType": "EXTENSION",
                            "appInstallType": "ADMIN",
                            "displayName": "Work Ext",
                            "browserDeviceCount": "12",
                            "osUserCount": "3"
                        }]
                    }))
                    .into_response()
                }
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_essential_eight(
            "Cfixture",
            &[CHROME_REPORTS_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    let snapshot = reading.chrome_reports.unwrap();
    assert_eq!(snapshot.browser_versions.len(), 2);
    assert_eq!(snapshot.browser_versions[0].count, 25);
    assert_eq!(snapshot.browser_versions[1].count, 5);
    assert_eq!(snapshot.installed_apps.len(), 1);
    assert_eq!(snapshot.installed_apps[0].total_installs(), Some(15));
    assert_eq!(limited.load(Ordering::SeqCst), 2);

    // Missing scope returns ScopeDenied.
    let missing = directory
        .read_essential_eight("Cfixture", &[], "fixture-access")
        .await;
    assert_eq!(missing.chrome_reports, Err(SourceError::ScopeDenied));

    // Negative count string rejected as InvalidResponse.
    let bad_app = Router::new().route(
        "/v1/customers/Cfixture/reports:countChromeVersions",
        get(async || {
            Json(json!({
                "browserVersions": [{ "version": "132.0.0.1", "count": "-5" }]
            }))
        }),
    );
    let bad_dir = directory_serving(bad_app).await;
    let bad_reading = bad_dir
        .read_essential_eight(
            "Cfixture",
            &[CHROME_REPORTS_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    assert_eq!(
        bad_reading.chrome_reports,
        Err(SourceError::InvalidResponse)
    );
}

#[tokio::test]
async fn counts_managed_chrome_profile_installs_in_total_and_flags_profile_only_apps() {
    let app = Router::new()
        .route(
            "/v1/customers/Cfixture/reports:countChromeVersions",
            get(async || {
                Json(json!({
                    "browserVersions": [{
                        "version": "132.0.6834.154",
                        "channel": "STABLE",
                        "count": "20",
                        "system": "SYSTEM_MAC"
                    }]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/reports:countInstalledApps",
            get(async || {
                Json(json!({
                    "installedApps": [{
                        "appId": EXT_BAD,
                        "appType": "EXTENSION",
                        "appInstallType": "NORMAL",
                        "appSource": "CHROME_WEBSTORE",
                        "displayName": "Profile-Only Unsupported Extension",
                        "browserDeviceCount": "0",
                        "osUserCount": "0",
                        "profileCount": "15"
                    }]
                }))
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_essential_eight(
            "Cfixture",
            &[CHROME_REPORTS_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    let snapshot = reading.chrome_reports.unwrap();
    assert_eq!(snapshot.installed_apps.len(), 1);
    assert_eq!(snapshot.installed_apps[0].total_installs(), Some(15));

    let eval = evaluate(&snapshot, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.active_extension_count, 1);
    assert_eq!(eval.flagged_apps.len(), 1);
    assert_eq!(eval.flagged_apps[0].app_id, EXT_BAD);
    assert_eq!(eval.flagged_apps[0].installs, 15);

    // Overflow across browserDeviceCount + osUserCount + profileCount is rejected.
    let overflow_app = Router::new()
        .route(
            "/v1/customers/Cfixture/reports:countChromeVersions",
            get(async || {
                Json(json!({
                    "browserVersions": [{ "version": "132.0.6834.154", "count": "1" }]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/reports:countInstalledApps",
            get(async || {
                Json(json!({
                    "installedApps": [{
                        "appId": EXT_A,
                        "appType": "EXTENSION",
                        "browserDeviceCount": "1",
                        "osUserCount": "0",
                        "profileCount": u64::MAX.to_string()
                    }]
                }))
            }),
        );
    let overflow_dir = directory_serving(overflow_app).await;
    let overflow_reading = overflow_dir
        .read_essential_eight(
            "Cfixture",
            &[CHROME_REPORTS_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    assert_eq!(
        overflow_reading.chrome_reports,
        Err(SourceError::InvalidResponse)
    );
}

#[test]
fn aggregates_duplicate_count_installed_apps_rows_per_app_id() {
    let mut normal_row = extension(EXT_BAD, "Legacy Extension", 3, 2);
    normal_row.app_install_type = Some("NORMAL".to_owned());
    let snapshot = Snapshot {
        browser_versions: vec![browser("132.0.6834.154", 10, "STABLE")],
        installed_apps: vec![
            extension(EXT_BAD, "Legacy Extension", 5, 0),
            normal_row,
        ],
    };
    let eval = evaluate(&snapshot, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.flagged_apps.len(), 1);
    assert_eq!(eval.flagged_apps[0].app_id, EXT_BAD);
    assert_eq!(eval.flagged_apps[0].installs, 10);
    assert_eq!(eval.active_app_count, 1);
}

#[tokio::test]
async fn disabled_flagged_apps_still_fail_and_track_disabled_install_counts() {
    // Question 4 / Decision 8: an app that is installed but disabled still counts as installed
    // (ISM-1704 asks for removal), and disabled_installs is tracked for observations.
    let app = Router::new()
        .route(
            "/v1/customers/Cfixture/reports:countChromeVersions",
            get(async || {
                Json(json!({
                    "browserVersions": [{
                        "version": "132.0.6834.154",
                        "channel": "STABLE",
                        "count": "25"
                    }]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/reports:countInstalledApps",
            get(async || {
                Json(json!({
                    "installedApps": [
                        {
                            "appId": EXT_BAD,
                            "appType": "EXTENSION",
                            "appInstallType": "ADMIN",
                            "displayName": "Legacy Ext",
                            "browserDeviceCount": "4",
                            "osUserCount": "0",
                            "profileCount": "2",
                            "disabled": true
                        },
                        {
                            "appId": EXT_BAD,
                            "appType": "EXTENSION",
                            "appInstallType": "NORMAL",
                            "displayName": "Legacy Ext",
                            "browserDeviceCount": "3",
                            "osUserCount": "0",
                            "profileCount": "0",
                            "disabled": false
                        }
                    ]
                }))
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let snapshot = directory
        .read_essential_eight(
            "Cfixture",
            &[CHROME_REPORTS_SCOPE.to_owned()],
            "fixture-access",
        )
        .await
        .chrome_reports
        .unwrap();
    assert!(snapshot.installed_apps[0].disabled);
    assert!(!snapshot.installed_apps[1].disabled);

    let eval = evaluate(&snapshot, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.active_app_count, 1);
    assert_eq!(eval.flagged_apps.len(), 1);
    assert_eq!(eval.flagged_apps[0].installs, 9);
    assert_eq!(eval.flagged_apps[0].disabled_installs, 6);

    // Purely disabled single row still fails ISM-1704.
    let all_disabled = Snapshot {
        browser_versions: snapshot.browser_versions.clone(),
        installed_apps: vec![snapshot.installed_apps[0].clone()],
    };
    let disabled_eval = evaluate(&all_disabled, &params(&[131, 132], Some(&[EXT_BAD])));
    assert_eq!(disabled_eval.outcome, Outcome::Failed);
    assert_eq!(disabled_eval.flagged_apps[0].installs, 6);
    assert_eq!(disabled_eval.flagged_apps[0].disabled_installs, 6);
}

#[test]
fn flash_player_detection_matches_component_ids_and_canonical_names_without_false_positives() {
    // 283-38: documented Chromium PepperFlash component IDs match even without displayName.
    for component_id in [
        "mimojjlkmoijpicakmndhoigimigcmbb",
        "ckjlcfmdbdglblbjglepgnoekdnkoklc",
    ] {
        let app = InstalledAppReport {
            app_id: component_id.to_owned(),
            app_type: Some("CHROME_APP".to_owned()),
            app_install_type: None,
            app_source: None,
            display_name: None,
            browser_device_count: 1,
            os_user_count: 0,
            profile_count: 0,
            disabled: false,
        };
        assert!(app.is_flash_player(), "{component_id}");
        let eval = evaluate(
            &Snapshot {
                browser_versions: vec![browser("132.0.6834.154", 5, "STABLE")],
                installed_apps: vec![app],
            },
            &Parameters::default(),
        );
        assert_eq!(eval.outcome, Outcome::Failed, "{component_id}");
        assert!(eval.flagged_apps[0].flash_player);
    }

    // Canonical Flash display names match.
    for flash_name in [
        "Adobe Flash Player",
        "  Adobe   Flash   Player 32.0.0.465 ",
        "Adobe Flash v32",
        "Pepper Flash",
        "Shockwave Flash (PPAPI)",
        "Flash Player",
    ] {
        assert!(
            extension(EXT_A, flash_name, 1, 0).is_flash_player(),
            "expected Flash match for {flash_name}"
        );
    }

    // Unrelated extensions mentioning "Flash Player" must NOT false-positive.
    let benign: Vec<InstalledAppReport> = [
        "Flash Player Blocker",
        "Adobe Flash Player Guide",
        "Ruffle Flash Player Emulator",
        "Disable Adobe Flash",
    ]
    .into_iter()
    .map(|name| extension(EXT_A, name, 2, 0))
    .collect();
    for app in &benign {
        assert!(
            !app.is_flash_player(),
            "false positive Flash match for {:?}",
            app.display_name
        );
    }
    let eval = evaluate(
        &Snapshot {
            browser_versions: vec![browser("132.0.6834.154", 5, "STABLE")],
            installed_apps: benign,
        },
        &params(&[131, 132], Some(&[])),
    );
    assert_eq!(eval.outcome, Outcome::Passed);
    assert!(eval.flagged_apps.is_empty());
}
