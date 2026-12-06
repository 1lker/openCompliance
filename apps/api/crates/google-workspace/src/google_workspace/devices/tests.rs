use std::{
    collections::HashMap,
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
use chrono::{DateTime, Utc};
use serde_json::json;

use super::{
    ChromeOsDevice, DeviceFailureReason, DeviceGapReason, MobileDevice, OsPlatform, OsVersion,
    Parameters, SupportedRelease, evaluate, parse_auto_update_expiration, parse_chromeos_version,
    parse_last_sync, parse_mobile_os_version, parse_supported_release, valid_supported_release,
};
use crate::google_workspace::{
    CHROMEOS_DEVICES_SCOPE, MOBILE_DEVICES_SCOPE, Outcome, SourceError,
    constants::{ISM_1407_1501_DEFAULT_MAX_SYNC_AGE_DAYS, ISM_1407_DEFAULT_SUPPORTED_OS_RELEASES},
    tests::directory_serving,
};

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn now() -> DateTime<Utc> {
    at("2026-12-06T12:00:00Z")
}

fn future_aue_millis() -> String {
    at("2029-06-01T00:00:00Z").timestamp_millis().to_string()
}

fn past_aue_millis() -> String {
    at("2026-06-01T00:00:00Z").timestamp_millis().to_string()
}

fn chromeos(
    id: &str,
    status: &str,
    os_version: &str,
    aue: Option<&str>,
    last_sync: &str,
) -> ChromeOsDevice {
    ChromeOsDevice {
        device_id: id.to_owned(),
        status: Some(status.to_owned()),
        last_sync: Some(last_sync.to_owned()),
        os_version: Some(os_version.to_owned()),
        platform_version: None,
        auto_update_through: None,
        auto_update_expiration: aue.map(ToOwned::to_owned),
        support_end_date: None,
        org_unit_path: Some("/".to_owned()),
    }
}

fn mobile(id: &str, status: &str, os: &str, last_sync: &str) -> MobileDevice {
    MobileDevice {
        resource_id: id.to_owned(),
        device_id: Some(id.to_owned()),
        status: Some(status.to_owned()),
        last_sync: Some(last_sync.to_owned()),
        os: Some(os.to_owned()),
        release_version: None,
        build_number: None,
        security_patch_level: None,
        device_type: None,
    }
}

fn params(releases: &[&str], max_sync_age_days: u16) -> Parameters {
    Parameters {
        supported_os_releases: Some(
            releases
                .iter()
                .map(|r| parse_supported_release(r).unwrap())
                .collect(),
        ),
        max_sync_age_days: Some(max_sync_age_days),
    }
}

#[test]
fn ism_constants_leave_os_releases_and_sync_age_unset() {
    assert!(ISM_1407_DEFAULT_SUPPORTED_OS_RELEASES.is_none());
    assert!(ISM_1407_1501_DEFAULT_MAX_SYNC_AGE_DAYS.is_none());
}

#[test]
fn parses_and_normalizes_releases_versions_and_expiration_timestamps() {
    assert!(valid_supported_release("chromeos:132"));
    assert!(valid_supported_release("  ANDROID:15 "));
    assert!(valid_supported_release("ios:18.2"));
    assert!(valid_supported_release("iPadOS:18"));
    assert!(!valid_supported_release("chromeos: 132"));
    assert!(!valid_supported_release("chromeos:0132"));
    assert!(!valid_supported_release("ios:18.02"));
    assert!(!valid_supported_release("ios:18.00"));
    assert!(!valid_supported_release("windows:11"));
    assert!(!valid_supported_release("android:0"));
    assert!(!valid_supported_release("ios:abc"));
    assert!(!valid_supported_release("android"));

    assert_eq!(
        parse_supported_release("  ChromeOS:132 "),
        Some(SupportedRelease {
            platform: OsPlatform::ChromeOs,
            major: 132,
            minor: None,
        })
    );
    assert_eq!(
        parse_chromeos_version("132.0.6834.154"),
        Some(OsVersion {
            platform: OsPlatform::ChromeOs,
            major: 132,
            minor: Some(0),
        })
    );
    assert_eq!(
        parse_mobile_os_version(Some("Android 15.0.1"), None, None),
        Some(OsVersion {
            platform: OsPlatform::Android,
            major: 15,
            minor: Some(0),
        })
    );
    assert_eq!(
        parse_mobile_os_version(Some("iOS 18.2.1"), None, None),
        Some(OsVersion {
            platform: OsPlatform::Ios,
            major: 18,
            minor: Some(2),
        })
    );
    assert_eq!(
        parse_mobile_os_version(Some("iPadOS 18.1"), None, None),
        Some(OsVersion {
            platform: OsPlatform::IpadOs,
            major: 18,
            minor: Some(1),
        })
    );
    assert_eq!(
        parse_mobile_os_version(None, Some("14"), Some("ANDROID")),
        Some(OsVersion {
            platform: OsPlatform::Android,
            major: 14,
            minor: None,
        })
    );
    assert_eq!(
        parse_auto_update_expiration(&future_aue_millis()),
        Some(at("2029-06-01T00:00:00Z"))
    );
    assert_eq!(parse_auto_update_expiration("0"), None);
    assert_eq!(parse_auto_update_expiration("-100"), None);
    assert_eq!(parse_auto_update_expiration("not-a-timestamp"), None);
}

#[test]
fn passes_when_all_active_chromeos_and_mobile_devices_are_supported_fresh_and_not_expired() {
    let future = future_aue_millis();
    let chrome = vec![
        chromeos(
            "cb-1",
            "ACTIVE",
            "132.0.6834.154",
            Some(&future),
            "2026-12-05T10:00:00Z",
        ),
        // Deprovisioned expired device is inactive and ignored.
        chromeos(
            "cb-old",
            "DEPROVISIONED",
            "90.0.1.0",
            Some(&past_aue_millis()),
            "2024-01-01T00:00:00Z",
        ),
    ];
    let mob = vec![
        mobile("m-1", "APPROVED", "Android 15", "2026-12-04T08:00:00Z"),
        mobile("m-2", "APPROVED", "iOS 18.2", "2026-12-06T01:00:00Z"),
        // Blocked device is inactive and ignored.
        mobile("m-blocked", "BLOCKED", "Android 10", "2023-01-01T00:00:00Z"),
    ];
    let eval = evaluate(
        Some(&chrome),
        Some(&mob),
        &params(
            &[
                "chromeos:131",
                "chromeos:132",
                "android:14",
                "android:15",
                "ios:18",
            ],
            14,
        ),
        now(),
    );
    assert_eq!(eval.outcome, Outcome::Passed);
    assert_eq!(eval.active_chromeos, 1);
    assert_eq!(eval.inactive_chromeos, 1);
    assert_eq!(eval.active_mobile, 2);
    assert_eq!(eval.inactive_mobile, 1);
    assert!(eval.failing.is_empty());
    assert!(eval.incomplete.is_empty());
}

#[test]
fn fails_expired_chromeos_even_with_unset_settings_or_missing_mobile_scope() {
    let past = past_aue_millis();
    let chrome = vec![chromeos(
        "cb-expired",
        "ACTIVE",
        "132.0.6834.154",
        Some(&past),
        "2026-12-05T10:00:00Z",
    )];
    // Mobile unread (None) AND settings completely unset -> ChromeOS native AUE expiration still FAILS!
    let eval = evaluate(Some(&chrome), None, &Parameters::default(), now());
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.failing.len(), 1);
    assert_eq!(eval.failing[0].device_id, "cb-expired");
    assert!(matches!(
        eval.failing[0].reasons[0],
        DeviceFailureReason::AutoUpdateExpired { .. }
    ));
}

#[test]
fn fails_chromeos_or_mobile_device_outside_configured_supported_releases() {
    let future = future_aue_millis();
    let chrome = vec![chromeos(
        "cb-old-os",
        "ACTIVE",
        "128.0.1.0",
        Some(&future),
        "2026-12-05T10:00:00Z",
    )];
    let mob = vec![mobile(
        "m-old-os",
        "APPROVED",
        "Android 12",
        "2026-12-05T10:00:00Z",
    )];
    let eval = evaluate(
        Some(&chrome),
        Some(&mob),
        &params(
            &["chromeos:131", "chromeos:132", "android:14", "android:15"],
            14,
        ),
        now(),
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert_eq!(eval.failing.len(), 2);
    assert!(eval.failing.iter().any(|d| d.device_id == "cb-old-os"));
    assert!(eval.failing.iter().any(|d| d.device_id == "m-old-os"));
}

#[test]
fn insufficient_evidence_for_stale_sync_blank_fields_empty_fleet_or_unset_settings() {
    let future = future_aue_millis();
    let valid_params = params(&["chromeos:132", "android:15"], 14);

    // Empty fleet -> insufficient evidence.
    assert_eq!(
        evaluate(Some(&[]), Some(&[]), &valid_params, now()).outcome,
        Outcome::InsufficientEvidence
    );

    // Partial endpoints (mobile unread) with passing ChromeOS -> insufficient evidence.
    let good_chrome = vec![chromeos(
        "cb-1",
        "ACTIVE",
        "132.0.6834.154",
        Some(&future),
        "2026-12-05T10:00:00Z",
    )];
    assert_eq!(
        evaluate(Some(&good_chrome), None, &valid_params, now()).outcome,
        Outcome::InsufficientEvidence
    );

    // Stale lastSync (older than 14 days).
    let stale_chrome = vec![chromeos(
        "cb-stale",
        "ACTIVE",
        "132.0.6834.154",
        Some(&future),
        "2026-11-01T10:00:00Z",
    )];
    let eval = evaluate(Some(&stale_chrome), Some(&[]), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.incomplete[0]
            .reasons
            .iter()
            .any(|r| matches!(r, DeviceGapReason::StaleLastSync { .. }))
    );

    // Blank autoUpdateExpiration.
    let blank_aue = vec![chromeos(
        "cb-no-aue",
        "ACTIVE",
        "132.0.6834.154",
        None,
        "2026-12-05T10:00:00Z",
    )];
    let eval = evaluate(Some(&blank_aue), Some(&[]), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.incomplete[0]
            .reasons
            .contains(&DeviceGapReason::MissingAutoUpdateExpiration)
    );

    // Blank mobile OS version.
    let blank_os = vec![mobile("m-no-os", "APPROVED", "", "2026-12-05T10:00:00Z")];
    let eval = evaluate(Some(&[]), Some(&blank_os), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.incomplete[0]
            .reasons
            .contains(&DeviceGapReason::MissingOsVersion)
    );

    // Unset max_sync_age_days -> insufficient evidence.
    let unset_sync = Parameters {
        supported_os_releases: valid_params.supported_os_releases.clone(),
        max_sync_age_days: None,
    };
    let eval = evaluate(Some(&good_chrome), Some(&[]), &unset_sync, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_sync_age_setting);

    // Supported releases configured for ChromeOS only, while an active iOS device is present.
    let ios_mob = vec![mobile(
        "m-ios",
        "APPROVED",
        "iOS 18.2",
        "2026-12-05T10:00:00Z",
    )];
    let eval = evaluate(Some(&good_chrome), Some(&ios_mob), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_releases_platforms.contains(&OsPlatform::Ios));
}

#[tokio::test]
async fn collects_paginated_chromeos_and_mobile_devices_and_classifies_errors() {
    let limited = Arc::new(AtomicUsize::new(0));
    let limited_mobile = limited.clone();
    let future = future_aue_millis();
    let app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/devices/chromeos",
            get(
                move |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                    let future = future.clone();
                    async move {
                        assert_eq!(headers["authorization"], "Bearer fixture-access");
                        assert_eq!(query["projection"], "FULL");
                        assert_eq!(query["maxResults"], "300");
                        assert!(
                            query["fields"].contains("autoUpdateThrough"),
                            "missing autoUpdateThrough in fields: {}",
                            query["fields"]
                        );
                        match query.get("pageToken").map(String::as_str) {
                            None => Json(json!({
                                "chromeosdevices": [{
                                    "deviceId": "cb-1",
                                    "status": "ACTIVE",
                                    "lastSync": "2026-12-05T10:00:00Z",
                                    "osVersion": "132.0.6834.154",
                                    "autoUpdateThrough": "2029-06-30T23:59:59Z",
                                    "autoUpdateExpiration": future
                                }],
                                "nextPageToken": "p2"
                            }))
                            .into_response(),
                            Some("p2") => Json(json!({
                                "chromeosdevices": [{
                                    "deviceId": "cb-2",
                                    "status": "DISABLED",
                                    "osVersion": "120.0.0.0"
                                }]
                            }))
                            .into_response(),
                            _ => StatusCode::BAD_REQUEST.into_response(),
                        }
                    }
                },
            ),
        )
        .route(
            "/admin/directory/v1/customer/Cfixture/devices/mobile",
            get(move |Query(query): Query<HashMap<String, String>>| {
                let limited_mobile = limited_mobile.clone();
                async move {
                    assert_eq!(query["projection"], "FULL");
                    assert_eq!(query["maxResults"], "100");
                    if limited_mobile.fetch_add(1, Ordering::SeqCst) == 0 {
                        return StatusCode::TOO_MANY_REQUESTS.into_response();
                    }
                    Json(json!({
                        "mobiledevices": [{
                            "resourceId": "m-1",
                            "deviceId": "dev-m-1",
                            "status": "APPROVED",
                            "lastSync": "2026-12-05T09:00:00Z",
                            "os": "Android 15",
                            "releaseVersion": "15"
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
            &[
                CHROMEOS_DEVICES_SCOPE.to_owned(),
                MOBILE_DEVICES_SCOPE.to_owned(),
            ],
            "fixture-access",
        )
        .await;
    assert_eq!(reading.devices.chromeos.as_ref().unwrap().len(), 2);
    assert_eq!(reading.devices.mobile.as_ref().unwrap().len(), 1);
    assert_eq!(limited.load(Ordering::SeqCst), 2);

    // Partial scopes: ChromeOS only -> mobile is ScopeDenied without breaking ChromeOS.
    let partial = directory
        .read_essential_eight(
            "Cfixture",
            &[CHROMEOS_DEVICES_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    assert_eq!(partial.devices.chromeos.unwrap().len(), 2);
    assert_eq!(partial.devices.mobile, Err(SourceError::ScopeDenied));
}

#[test]
fn rejects_out_of_range_platform_and_minor_version_tokens_matching_replay_bounds() {
    // Platform-style ChromeOS build numbers (> 9999) and out-of-range minor components must be
    // treated as unparseable telemetry so live evaluation never records a version that
    // `DeviceOsInputs::consistent()` rejects during offline replay.
    assert_eq!(parse_chromeos_version("15329.59.0"), None);
    assert_eq!(parse_chromeos_version("132.10000.0"), None);
    assert_eq!(
        parse_mobile_os_version(Some("Android 15.10000"), None, None),
        None
    );
    assert_eq!(
        parse_mobile_os_version(Some("iOS 10000.1"), None, None),
        None
    );
    // Upper bound 9999.9999 matches replay bounds and remains accepted.
    assert_eq!(
        parse_chromeos_version("9999.9999.0"),
        Some(OsVersion {
            platform: OsPlatform::ChromeOs,
            major: 9999,
            minor: Some(9999),
        })
    );

    let future = future_aue_millis();
    let chrome = vec![chromeos(
        "cb-platform-ver",
        "ACTIVE",
        "15329.59.0",
        Some(&future),
        "2026-12-05T10:00:00Z",
    )];
    let eval = evaluate(
        Some(&chrome),
        Some(&[]),
        &params(&["chromeos:132"], 14),
        now(),
    );
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.failing.is_empty());
    assert_eq!(eval.incomplete.len(), 1);
    assert!(
        eval.incomplete[0]
            .reasons
            .contains(&DeviceGapReason::MissingOsVersion)
    );
}

#[test]
fn keys_mobile_device_findings_and_gaps_by_unique_resource_id() {
    let make_mobile = |resource_id: &str, shared_device_id: &str, os: &str| MobileDevice {
        resource_id: resource_id.to_owned(),
        device_id: Some(shared_device_id.to_owned()),
        status: Some("APPROVED".to_owned()),
        last_sync: Some("2026-12-05T10:00:00Z".to_owned()),
        os: Some(os.to_owned()),
        release_version: None,
        build_number: None,
        security_patch_level: None,
        device_type: Some("ANDROID".to_owned()),
    };

    let failing_mob = vec![
        make_mobile("res-fail-1", "shared-hw-id", "Android 12"),
        make_mobile("res-fail-2", "shared-hw-id", "Android 12"),
    ];
    let fail_eval = evaluate(
        Some(&[]),
        Some(&failing_mob),
        &params(&["android:15"], 14),
        now(),
    );
    assert_eq!(fail_eval.outcome, Outcome::Failed);
    let fail_ids: Vec<&str> = fail_eval
        .failing
        .iter()
        .map(|device| device.device_id.as_str())
        .collect();
    assert_eq!(fail_ids, vec!["res-fail-1", "res-fail-2"]);

    let gap_mob = vec![
        make_mobile("res-gap-1", "shared-gap-id", ""),
        make_mobile("res-gap-2", "shared-gap-id", ""),
    ];
    let gap_eval = evaluate(
        Some(&[]),
        Some(&gap_mob),
        &params(&["android:15"], 14),
        now(),
    );
    assert_eq!(gap_eval.outcome, Outcome::InsufficientEvidence);
    let gap_ids: Vec<&str> = gap_eval
        .incomplete
        .iter()
        .map(|device| device.device_id.as_str())
        .collect();
    assert_eq!(gap_ids, vec!["res-gap-1", "res-gap-2"]);
}

#[test]
fn prefers_auto_update_through_over_deprecated_auto_update_expiration_and_support_end_date() {
    let valid_params = params(&["chromeos:132"], 14);
    let past = past_aue_millis();
    let future = future_aue_millis();

    // Extended Updates opt-in: expired legacy autoUpdateExpiration, future autoUpdateThrough -> PASSES.
    for through in ["2029-06-30T23:59:59Z", "2029-06-30", "2029-06"] {
        let mut device = chromeos(
            "cb-extended",
            "ACTIVE",
            "132.0.6834.154",
            Some(&past),
            "2026-12-05T10:00:00Z",
        );
        device.auto_update_through = Some(through.to_owned());
        let eval = evaluate(Some(&[device]), Some(&[]), &valid_params, now());
        assert_eq!(eval.outcome, Outcome::Passed, "autoUpdateThrough={through}");
    }

    // Absent legacy autoUpdateExpiration with valid future autoUpdateThrough -> PASSES.
    let mut only_through = chromeos(
        "cb-only-through",
        "ACTIVE",
        "132.0.6834.154",
        None,
        "2026-12-05T10:00:00Z",
    );
    only_through.auto_update_through = Some("2029-06".to_owned());
    assert_eq!(
        evaluate(Some(&[only_through]), Some(&[]), &valid_params, now()).outcome,
        Outcome::Passed
    );

    // Expired autoUpdateThrough fails even if deprecated autoUpdateExpiration is future.
    let mut expired_through = chromeos(
        "cb-exp-through",
        "ACTIVE",
        "132.0.6834.154",
        Some(&future),
        "2026-12-05T10:00:00Z",
    );
    expired_through.auto_update_through = Some("2026-06-30".to_owned());
    let eval = evaluate(Some(&[expired_through]), Some(&[]), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(matches!(
        eval.failing[0].reasons[0],
        DeviceFailureReason::AutoUpdateExpired { .. }
    ));

    // Corrupt non-empty autoUpdateThrough fails closed instead of falling back to deprecated field.
    let mut corrupt_through = chromeos(
        "cb-bad-through",
        "ACTIVE",
        "132.0.6834.154",
        Some(&future),
        "2026-12-05T10:00:00Z",
    );
    corrupt_through.auto_update_through = Some("not-a-date".to_owned());
    let eval = evaluate(Some(&[corrupt_through]), Some(&[]), &valid_params, now());
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.incomplete[0]
            .reasons
            .contains(&DeviceGapReason::MissingAutoUpdateExpiration)
    );

    // Legacy "0" autoUpdateExpiration falls back to supportEndDate.
    let mut fallback_support = chromeos(
        "cb-support-end",
        "ACTIVE",
        "132.0.6834.154",
        Some("0"),
        "2026-12-05T10:00:00Z",
    );
    fallback_support.support_end_date = Some("2029-06-30".to_owned());
    assert_eq!(
        evaluate(Some(&[fallback_support]), Some(&[]), &valid_params, now()).outcome,
        Outcome::Passed
    );
}

#[test]
fn rejects_future_last_sync_and_evaluates_date_only_through_dates_inclusively() {
    let valid_params = params(&["chromeos:132", "android:15"], 14);
    let current = now(); // 2026-12-06T12:00:00Z

    // Future lastSync is rejected as missing/corrupt telemetry (matching Entra).
    assert_eq!(parse_last_sync(Some("2099-01-01T00:00:00Z"), current), None);
    assert_eq!(parse_last_sync(Some("2026-12-06T12:00:01Z"), current), None);
    assert_eq!(
        parse_last_sync(Some("2026-12-06T12:00:00Z"), current),
        Some(current)
    );

    let future_sync_mob = vec![mobile(
        "m-future-sync",
        "APPROVED",
        "Android 15",
        "2099-01-01T00:00:00Z",
    )];
    let eval = evaluate(Some(&[]), Some(&future_sync_mob), &valid_params, current);
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(
        eval.incomplete[0]
            .reasons
            .contains(&DeviceGapReason::MissingLastSync)
    );

    // Date-only "YYYY-MM-DD" through dates are inclusive through the entire final UTC day.
    let mut final_day = chromeos(
        "cb-final-day",
        "ACTIVE",
        "132.0.6834.154",
        None,
        "2026-12-06T10:00:00Z",
    );
    final_day.auto_update_through = Some("2026-12-06".to_owned());
    assert_eq!(
        evaluate(
            Some(&[final_day.clone()]),
            Some(&[]),
            &valid_params,
            current
        )
        .outcome,
        Outcome::Passed
    );
    assert_eq!(
        evaluate(
            Some(&[final_day]),
            Some(&[]),
            &valid_params,
            at("2026-12-07T00:00:00Z"),
        )
        .outcome,
        Outcome::Failed
    );

    // Year-month "YYYY-MM" through dates include the entire final month (including leap years).
    let leap = parse_auto_update_expiration("2028-02").unwrap();
    assert_eq!(
        leap.format("%Y-%m-%d %H:%M:%S").to_string(),
        "2028-02-29 23:59:59"
    );
    let mut final_month = chromeos(
        "cb-final-month",
        "ACTIVE",
        "132.0.6834.154",
        None,
        "2026-12-31T20:00:00Z",
    );
    final_month.auto_update_through = Some("2026-12".to_owned());
    assert_eq!(
        evaluate(
            Some(&[final_month.clone()]),
            Some(&[]),
            &valid_params,
            at("2026-12-31T23:00:00Z"),
        )
        .outcome,
        Outcome::Passed
    );
    assert_eq!(
        evaluate(
            Some(&[final_month]),
            Some(&[]),
            &valid_params,
            at("2027-01-01T00:00:00Z"),
        )
        .outcome,
        Outcome::Failed
    );
}
