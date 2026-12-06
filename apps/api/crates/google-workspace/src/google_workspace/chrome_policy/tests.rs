use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::{Value, json};

use super::{
    OrgUnit, OuPolicies, Parameters, ResolvedPolicy, Snapshot, Violation, evaluate,
    normalize_extension_id, valid_extension_id, valid_policy_schema,
};
use crate::google_workspace::{
    CHROME_POLICY_SCOPE, ORGUNIT_SCOPE, Outcome, SourceError,
    constants::{
        ISM_1412_DEFAULT_REQUIRED_POLICY_SCHEMAS, ISM_1485_DEFAULT_AD_BLOCKER_EXTENSION_IDS,
        SCHEMA_ADS_INTRUSIVE, SCHEMA_ALLOW_OUTDATED_PLUGINS, SCHEMA_ALWAYS_AUTHORIZE_PLUGINS,
        SCHEMA_APPS_INSTALL_TYPE, SCHEMA_DEFAULT_PLUGINS_SETTING, SCHEMA_EXTENSION_BLOCKLIST,
        SCHEMA_EXTENSION_FORCELIST, SCHEMA_EXTENSION_SETTINGS,
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL, SCHEMA_SITE_PER_PROCESS,
    },
    tests::directory_serving,
};

const AD_BLOCKER_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ALT_AD_BLOCKER_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn org_unit(id: &str, path: &str) -> OrgUnit {
    OrgUnit {
        org_unit_id: id.to_owned(),
        org_unit_path: path.to_owned(),
        name: Some(path.to_owned()),
    }
}

fn policy(ou_id: &str, schema: &str, value: Value) -> ResolvedPolicy {
    ResolvedPolicy {
        target_resource: format!("orgunits/{ou_id}"),
        additional_target_keys: BTreeMap::new(),
        policy_schema: schema.to_owned(),
        value,
        source_resource: Some(format!("orgunits/{ou_id}")),
    }
}

fn app_install_policy(ou_id: &str, ext_id: &str, install_type: &str) -> ResolvedPolicy {
    let mut keys = BTreeMap::new();
    keys.insert("app_id".to_owned(), format!("chrome:{ext_id}"));
    ResolvedPolicy {
        target_resource: format!("orgunits/{ou_id}"),
        additional_target_keys: keys,
        policy_schema: SCHEMA_APPS_INSTALL_TYPE.to_owned(),
        value: json!({ "appInstallType": install_type }),
        source_resource: Some(format!("orgunits/{ou_id}")),
    }
}

fn compliant_policies(ou_id: &str) -> Vec<ResolvedPolicy> {
    vec![
        policy(
            ou_id,
            SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
            json!({ "safeBrowsingProtectionLevel": "SAFE_BROWSING_ENHANCED" }),
        ),
        policy(
            ou_id,
            SCHEMA_SITE_PER_PROCESS,
            json!({ "sitePerProcess": true }),
        ),
        policy(
            ou_id,
            SCHEMA_ADS_INTRUSIVE,
            json!({ "adsSettingForIntrusiveAdsSites": "ADS_BLOCKED" }),
        ),
        policy(
            ou_id,
            SCHEMA_EXTENSION_BLOCKLIST,
            json!({ "extensionInstallBlocklist": ["*"] }),
        ),
        policy(
            ou_id,
            SCHEMA_EXTENSION_FORCELIST,
            json!({
                "extensionInstallForcelist": [
                    format!("{AD_BLOCKER_ID};https://clients2.google.com/service/update2/crx")
                ]
            }),
        ),
    ]
}

fn configured_params(ad_blockers: &[&str], required_schemas: &[&str]) -> Parameters {
    Parameters {
        ad_blocker_extension_ids: Some(
            ad_blockers
                .iter()
                .map(|id| normalize_extension_id(id).unwrap())
                .collect(),
        ),
        required_policy_schemas: Some(
            required_schemas
                .iter()
                .map(|schema| (*schema).to_owned())
                .collect(),
        ),
    }
}

#[test]
fn ism_constants_leave_unbounded_lists_unset() {
    assert!(ISM_1412_DEFAULT_REQUIRED_POLICY_SCHEMAS.is_none());
    assert!(ISM_1485_DEFAULT_AD_BLOCKER_EXTENSION_IDS.is_none());
}

#[test]
fn normalizes_extension_ids_and_validates_policy_schemas() {
    assert!(valid_extension_id(AD_BLOCKER_ID));
    assert!(valid_extension_id(&AD_BLOCKER_ID.to_ascii_uppercase()));
    assert!(!valid_extension_id("too-short"));
    assert!(!valid_extension_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));
    assert_eq!(
        normalize_extension_id(&format!(
            "  {} ;https://clients2.google.com/service/update2/crx ",
            AD_BLOCKER_ID.to_ascii_uppercase()
        )),
        Some(AD_BLOCKER_ID.to_owned())
    );
    assert_eq!(
        normalize_extension_id(&format!("chrome:{}", AD_BLOCKER_ID.to_ascii_uppercase())),
        Some(AD_BLOCKER_ID.to_owned())
    );
    assert_eq!(normalize_extension_id("chrome:not-valid"), None);

    assert!(valid_policy_schema(
        "chrome.users.SafeBrowsingProtectionLevel"
    ));
    assert!(valid_policy_schema(
        "chrome.users.DeveloperToolsAvailability"
    ));
    assert!(!valid_policy_schema(
        "chrome.users.recommended.SafeBrowsingProtectionLevel"
    ));
    assert!(!valid_policy_schema("chrome.users."));
    assert!(!valid_policy_schema("other.policy"));
    assert!(!valid_policy_schema("chrome.users.Bad Schema"));
}

#[test]
fn passes_when_every_ou_enforces_mandatory_hardening_and_force_installed_ad_blocker() {
    let mut eng = compliant_policies("ou-eng");
    eng.push(policy(
        "ou-eng",
        "chrome.users.DeveloperToolsAvailability",
        json!({ "developerToolsAvailability": "DISALLOW" }),
    ));
    let mut root = compliant_policies("ou-root");
    root.push(policy(
        "ou-root",
        "chrome.users.DeveloperToolsAvailability",
        json!({ "developerToolsAvailability": "DISALLOW" }),
    ));
    let snapshot = Snapshot {
        org_units: vec![
            OuPolicies {
                org_unit: org_unit("ou-root", "/"),
                policies: root,
            },
            OuPolicies {
                org_unit: org_unit("ou-eng", "/Engineering"),
                policies: eng,
            },
        ],
    };
    let params = configured_params(
        &[AD_BLOCKER_ID],
        &["chrome.users.DeveloperToolsAvailability"],
    );
    let evaluation = evaluate(&snapshot, &params);
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert_eq!(evaluation.org_units_evaluated, 2);
    assert!(evaluation.non_compliant_ous.is_empty());
    assert_eq!(evaluation.compliant_ous, vec!["/", "/Engineering"]);
    assert!(!evaluation.missing_ad_blocker_setting);
    assert!(!evaluation.missing_required_schemas_setting);
}

#[test]
fn accepts_extension_settings_and_apps_install_type_as_force_install_and_blocklist() {
    // ExtensionSettings JSON object covering both "*" blocked and ad blocker force_installed.
    let ou_settings = OuPolicies {
        org_unit: org_unit("ou-1", "/Sales"),
        policies: vec![
            policy(
                "ou-1",
                SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                json!({ "safeBrowsingProtectionLevel": 1 }),
            ),
            policy(
                "ou-1",
                SCHEMA_SITE_PER_PROCESS,
                json!({ "sitePerProcess": true }),
            ),
            policy(
                "ou-1",
                SCHEMA_ADS_INTRUSIVE,
                json!({ "adsSettingForIntrusiveAdsSites": 2 }),
            ),
            policy(
                "ou-1",
                SCHEMA_EXTENSION_SETTINGS,
                json!({
                    "extensionSettings": {
                        "*": { "installation_mode": "blocked" },
                        AD_BLOCKER_ID: { "installation_mode": "force_installed" }
                    }
                }),
            ),
        ],
    };
    // ExtensionSettings serialized as string + chrome.users.apps.InstallType FORCED.
    let ou_apps = OuPolicies {
        org_unit: org_unit("ou-2", "/Ops"),
        policies: vec![
            policy(
                "ou-2",
                SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                json!({ "safeBrowsingProtectionLevel": "SAFE_BROWSING_STANDARD" }),
            ),
            policy(
                "ou-2",
                SCHEMA_SITE_PER_PROCESS,
                json!({ "sitePerProcess": true }),
            ),
            policy(
                "ou-2",
                SCHEMA_ADS_INTRUSIVE,
                json!({ "adsSettingForIntrusiveAdsSites": "ADS_BLOCKED" }),
            ),
            policy(
                "ou-2",
                SCHEMA_EXTENSION_SETTINGS,
                json!({
                    "extensionSettings": r#"{"*":{"installation_mode":"blocked"}}"#
                }),
            ),
            app_install_policy("ou-2", ALT_AD_BLOCKER_ID, "FORCED"),
        ],
    };
    let snapshot = Snapshot {
        org_units: vec![ou_settings, ou_apps],
    };
    let params = configured_params(&[AD_BLOCKER_ID, ALT_AD_BLOCKER_ID], &[]);
    let evaluation = evaluate(&snapshot, &params);
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert!(evaluation.non_compliant_ous.is_empty());
}

#[test]
fn fails_each_hardening_ad_blocking_plugin_and_mandatory_lock_violation() {
    let params = configured_params(&[AD_BLOCKER_ID], &[]);

    // 1. Safe Browsing disabled (ISM-1412)
    let mut sb_off = compliant_policies("ou-1");
    sb_off[0] = policy(
        "ou-1",
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
        json!({ "safeBrowsingProtectionLevel": "NO_PROTECTION" }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: sb_off,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::SafeBrowsingNotEnforced)
    );

    // 2. Site isolation disabled (ISM-1412)
    let mut site_off = compliant_policies("ou-1");
    site_off[1] = policy(
        "ou-1",
        SCHEMA_SITE_PER_PROCESS,
        json!({ "sitePerProcess": false }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: site_off,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::SiteIsolationNotEnforced)
    );

    // 3. Intrusive ads allowed (ISM-1485)
    let mut ads_allowed = compliant_policies("ou-1");
    ads_allowed[2] = policy(
        "ou-1",
        SCHEMA_ADS_INTRUSIVE,
        json!({ "adsSettingForIntrusiveAdsSites": "ADS_ALLOWED" }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: ads_allowed,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::IntrusiveAdsNotBlocked)
    );

    // 4. Legacy plugins allowed (ISM-1486)
    for (schema, val) in [
        (
            SCHEMA_ALLOW_OUTDATED_PLUGINS,
            json!({ "allowOutdatedPlugins": true }),
        ),
        (
            SCHEMA_ALWAYS_AUTHORIZE_PLUGINS,
            json!({ "alwaysAuthorizePlugins": true }),
        ),
        (
            SCHEMA_DEFAULT_PLUGINS_SETTING,
            json!({ "defaultPluginsSetting": "ALLOW_PLUGINS" }),
        ),
    ] {
        let mut legacy = compliant_policies("ou-1");
        legacy.push(policy("ou-1", schema, val));
        let eval = evaluate(
            &Snapshot {
                org_units: vec![OuPolicies {
                    org_unit: org_unit("ou-1", "/"),
                    policies: legacy,
                }],
            },
            &params,
        );
        assert_eq!(eval.outcome, Outcome::Failed, "{schema}");
        assert!(
            eval.non_compliant_ous[0]
                .violations
                .contains(&Violation::LegacyPluginsPermitted),
            "{schema}"
        );
    }

    // 5. Missing wildcard extension blocklist (ISM-1486)
    let mut no_blocklist = compliant_policies("ou-1");
    no_blocklist.remove(3);
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: no_blocklist,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::ExtensionBlocklistNotEnforced)
    );

    // 6. Approved ad blocker only normal_installed (users can uninstall -> fails ISM-1485/1585)
    let mut normal_only = compliant_policies("ou-1");
    normal_only.pop();
    normal_only.push(policy(
        "ou-1",
        SCHEMA_EXTENSION_SETTINGS,
        json!({
            "extensionSettings": {
                "*": { "installation_mode": "blocked" },
                AD_BLOCKER_ID: { "installation_mode": "normal_installed" }
            }
        }),
    ));
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: normal_only,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::AdBlockerNotForceInstalled)
    );

    // 7. Recommended-only security policy lets users override settings (ISM-1585)
    let mut rec_only = compliant_policies("ou-1");
    rec_only[0] = policy(
        "ou-1",
        "chrome.users.recommended.SafeBrowsingProtectionLevel",
        json!({ "safeBrowsingProtectionLevel": "SAFE_BROWSING_ENHANCED" }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: rec_only,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(eval.non_compliant_ous[0].violations.iter().any(|v| matches!(
        v,
        Violation::RecommendedOnlyPolicy(s) if s == "chrome.users.recommended.SafeBrowsingProtectionLevel"
    )));

    // 8. Operator-specified required schema missing (ISM-1412)
    let params_with_extra =
        configured_params(&[AD_BLOCKER_ID], &["chrome.users.PasswordManagerEnabled"]);
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: compliant_policies("ou-1"),
            }],
        },
        &params_with_extra,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .iter()
            .any(|v| matches!(
                v,
                Violation::MissingRequiredSchema(s) if s == "chrome.users.PasswordManagerEnabled"
            ))
    );
}

#[test]
fn insufficient_evidence_when_empty_or_settings_unset_but_known_failures_still_fail() {
    let full = Snapshot {
        org_units: vec![OuPolicies {
            org_unit: org_unit("ou-1", "/"),
            policies: compliant_policies("ou-1"),
        }],
    };
    let configured = configured_params(&[AD_BLOCKER_ID], &[]);

    // No OUs at all -> insufficient evidence.
    assert_eq!(
        evaluate(&Snapshot { org_units: vec![] }, &configured).outcome,
        Outcome::InsufficientEvidence
    );

    // OUs exist but zero Chrome policies resolved across tenant (CBCM unconfigured).
    assert_eq!(
        evaluate(
            &Snapshot {
                org_units: vec![OuPolicies {
                    org_unit: org_unit("ou-1", "/"),
                    policies: vec![],
                }],
            },
            &configured,
        )
        .outcome,
        Outcome::InsufficientEvidence
    );

    // Unset settings on an otherwise compliant OU -> insufficient evidence.
    let unset_eval = evaluate(&full, &Parameters::default());
    assert_eq!(unset_eval.outcome, Outcome::InsufficientEvidence);
    assert!(unset_eval.missing_ad_blocker_setting);
    assert!(unset_eval.missing_required_schemas_setting);

    // Empty ad-blocker list ("none") cannot satisfy ISM-1485 -> insufficient evidence.
    let empty_ad_blockers = Parameters {
        ad_blocker_extension_ids: Some(BTreeSet::new()),
        required_policy_schemas: Some(BTreeSet::new()),
    };
    let eval = evaluate(&full, &empty_ad_blockers);
    assert_eq!(eval.outcome, Outcome::InsufficientEvidence);
    assert!(eval.missing_ad_blocker_setting);

    // A weakening failure still fails even when both settings are unset.
    let mut failing = compliant_policies("ou-1");
    failing[2] = policy(
        "ou-1",
        SCHEMA_ADS_INTRUSIVE,
        json!({ "adsSettingForIntrusiveAdsSites": "ADS_ALLOWED" }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: failing,
            }],
        },
        &Parameters::default(),
    );
    assert_eq!(eval.outcome, Outcome::Failed);
}

#[tokio::test]
async fn collects_org_units_and_paginated_policies_and_classifies_http_errors() {
    let limited = Arc::new(AtomicUsize::new(0));
    let limited_post = limited.clone();
    let app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/orgunits",
            get(async |headers: HeaderMap| {
                assert_eq!(headers["authorization"], "Bearer fixture-access");
                Json(json!({
                    "organizationUnits": [
                        { "orgUnitId": "id:03phroot", "orgUnitPath": "/", "name": "Root" },
                        { "orgUnitId": "03pheng", "orgUnitPath": "/Engineering", "name": "Eng" }
                    ]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(async move |Json(body): Json<Value>| {
                let target = body["policyTargetKey"]["targetResource"].as_str().unwrap();
                assert_eq!(body["policySchemaFilter"], "chrome.users.*");
                match (target, body.get("pageToken").and_then(Value::as_str)) {
                    ("orgunits/03phroot", None) => Json(json!({
                        "resolvedPolicies": [{
                            "targetKey": { "targetResource": "orgunits/03phroot" },
                            "value": {
                                "policySchema": SCHEMA_SITE_PER_PROCESS,
                                "value": { "sitePerProcess": true }
                            },
                            "sourceKey": { "targetResource": "orgunits/03phroot" }
                        }],
                        "nextPageToken": "empty"
                    }))
                    .into_response(),
                    ("orgunits/03phroot", Some("empty")) => {
                        Json(json!({ "nextPageToken": "p2" })).into_response()
                    }
                    ("orgunits/03phroot", Some("p2")) => {
                        if limited_post.fetch_add(1, Ordering::SeqCst) == 0 {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({ "error": { "status": "RESOURCE_EXHAUSTED" } })),
                            )
                                .into_response();
                        }
                        Json(json!({
                            "resolvedPolicies": [{
                                "targetKey": { "targetResource": "orgunits/03phroot" },
                                "value": {
                                    "policySchema": SCHEMA_ADS_INTRUSIVE,
                                    "value": { "adsSettingForIntrusiveAdsSites": "ADS_BLOCKED" }
                                }
                            }]
                        }))
                        .into_response()
                    }
                    ("orgunits/03pheng", None) => {
                        Json(json!({ "resolvedPolicies": [] })).into_response()
                    }
                    _ => StatusCode::BAD_REQUEST.into_response(),
                }
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_essential_eight(
            "Cfixture",
            &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    let snapshot = reading.chrome_policies.unwrap();
    assert_eq!(snapshot.org_units.len(), 2);
    assert_eq!(snapshot.org_units[0].org_unit.org_unit_id, "03phroot");
    assert_eq!(snapshot.org_units[0].policies.len(), 2);
    assert_eq!(limited.load(Ordering::SeqCst), 2);

    // Missing either required scope returns ScopeDenied without calling Google.
    for scopes in [
        vec![CHROME_POLICY_SCOPE.to_owned()],
        vec![ORGUNIT_SCOPE.to_owned()],
        vec![],
    ] {
        let missing = directory
            .read_essential_eight("Cfixture", &scopes, "fixture-access")
            .await;
        assert_eq!(missing.chrome_policies, Err(SourceError::ScopeDenied));
    }

    // Error classification: 401 != 403, 400 invalid_grant == Authentication, unknown never grants.
    let cases = [
        (
            StatusCode::UNAUTHORIZED,
            json!({ "error": { "status": "UNAUTHENTICATED" } }),
            SourceError::Authentication,
        ),
        (
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_grant" }),
            SourceError::Authentication,
        ),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": { "status": "UNAUTHENTICATED", "errors": [{ "reason": "authError" }] } }),
            SourceError::Authentication,
        ),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": { "status": "PERMISSION_DENIED", "errors": [{ "reason": "insufficientPermissions" }] } }),
            SourceError::ScopeDenied,
        ),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": { "status": "MYSTERY_ERROR", "errors": [{ "reason": "unknownCode" }] } }),
            SourceError::ScopeDenied,
        ),
        (
            StatusCode::NOT_FOUND,
            json!({ "error": { "status": "NOT_FOUND" } }),
            SourceError::Unavailable,
        ),
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": { "status": "INTERNAL" } }),
            SourceError::Unavailable,
        ),
    ];
    for (status, body, expected) in cases {
        let app = Router::new()
            .route(
                "/admin/directory/v1/customer/Cfixture/orgunits",
                get(async || {
                    Json(json!({
                        "organizationUnits": [
                            { "orgUnitId": "id:03phroot", "orgUnitPath": "/" }
                        ]
                    }))
                }),
            )
            .route(
                "/v1/customers/Cfixture/policies:resolve",
                post(move || {
                    let body = body.clone();
                    async move { (status, Json(body)) }
                }),
            );
        let dir = directory_serving(app)
            .await
            .with_backoff_unit(Duration::from_millis(1));
        let result = dir
            .read_essential_eight(
                "Cfixture",
                &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
                "fixture-access",
            )
            .await;
        assert_eq!(result.chrome_policies, Err(expected), "{status}");
    }
}

#[tokio::test]
async fn resolves_apps_and_recommended_sub_namespaces_with_leaf_only_wildcards() {
    use std::sync::Mutex;

    let seen_filters: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
    let seen_filters_post = seen_filters.clone();

    let app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/orgunits",
            get(async || {
                Json(json!({
                    "organizationUnits": [
                        { "orgUnitId": "id:03phapps", "orgUnitPath": "/Apps", "name": "Apps" },
                        { "orgUnitId": "id:03phrec", "orgUnitPath": "/Rec", "name": "Rec" }
                    ]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(async move |Json(body): Json<Value>| {
                let target = body["policyTargetKey"]["targetResource"]
                    .as_str()
                    .unwrap_or_default();
                let filter = body["policySchemaFilter"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                seen_filters_post.lock().unwrap().insert(filter.clone());

                // Google Chrome Policy API v1 `*` wildcard is leaf-only and never returns
                // sub-namespaces (`chrome.users.apps.*`, `chrome.users.recommended.*`) when
                // only `chrome.users.*` is requested.
                match (target, filter.as_str()) {
                    ("orgunits/03phapps", "chrome.users.*") => Json(json!({
                        "resolvedPolicies": [
                            {
                                "targetKey": { "targetResource": "orgunits/03phapps" },
                                "value": {
                                    "policySchema": SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                                    "value": { "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }
                                }
                            },
                            {
                                "targetKey": { "targetResource": "orgunits/03phapps" },
                                "value": {
                                    "policySchema": SCHEMA_SITE_PER_PROCESS,
                                    "value": { "sitePerProcess": true }
                                }
                            },
                            {
                                "targetKey": { "targetResource": "orgunits/03phapps" },
                                "value": {
                                    "policySchema": SCHEMA_ADS_INTRUSIVE,
                                    "value": { "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }
                                }
                            },
                            {
                                "targetKey": { "targetResource": "orgunits/03phapps" },
                                "value": {
                                    "policySchema": SCHEMA_EXTENSION_BLOCKLIST,
                                    "value": { "extensionInstallBlocklist": ["*"] }
                                }
                            }
                        ]
                    }))
                    .into_response(),
                    ("orgunits/03phapps", "chrome.users.apps.*") => Json(json!({
                        "resolvedPolicies": [{
                            "targetKey": {
                                "targetResource": "orgunits/03phapps",
                                "additionalTargetKeys": {
                                    "app_id": format!("chrome:{AD_BLOCKER_ID}")
                                }
                            },
                            "value": {
                                "policySchema": SCHEMA_APPS_INSTALL_TYPE,
                                "value": { "appInstallType": "FORCED" }
                            }
                        }]
                    }))
                    .into_response(),
                    ("orgunits/03phrec", "chrome.users.*") => Json(json!({
                        "resolvedPolicies": [
                            {
                                "targetKey": { "targetResource": "orgunits/03phrec" },
                                "value": {
                                    "policySchema": SCHEMA_SITE_PER_PROCESS,
                                    "value": { "sitePerProcess": true }
                                }
                            },
                            {
                                "targetKey": { "targetResource": "orgunits/03phrec" },
                                "value": {
                                    "policySchema": SCHEMA_ADS_INTRUSIVE,
                                    "value": { "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }
                                }
                            },
                            {
                                "targetKey": { "targetResource": "orgunits/03phrec" },
                                "value": {
                                    "policySchema": SCHEMA_EXTENSION_BLOCKLIST,
                                    "value": { "extensionInstallBlocklist": ["*"] }
                                }
                            }
                        ]
                    }))
                    .into_response(),
                    ("orgunits/03phrec", "chrome.users.apps.*") => Json(json!({
                        "resolvedPolicies": [{
                            "targetKey": {
                                "targetResource": "orgunits/03phrec",
                                "additionalTargetKeys": {
                                    "app_id": format!("chrome:{AD_BLOCKER_ID}")
                                }
                            },
                            "value": {
                                "policySchema": SCHEMA_APPS_INSTALL_TYPE,
                                "value": { "appInstallType": "FORCED" }
                            }
                        }]
                    }))
                    .into_response(),
                    ("orgunits/03phrec", "chrome.users.recommended.*") => Json(json!({
                        "resolvedPolicies": [{
                            "targetKey": { "targetResource": "orgunits/03phrec" },
                            "value": {
                                "policySchema": "chrome.users.recommended.SafeBrowsingProtectionLevel",
                                "value": { "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }
                            }
                        }]
                    }))
                    .into_response(),
                    _ => Json(json!({ "resolvedPolicies": [] })).into_response(),
                }
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_essential_eight(
            "Cfixture",
            &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
            "fixture-access",
        )
        .await;
    let snapshot = reading.chrome_policies.unwrap();
    let filters = seen_filters.lock().unwrap().clone();
    assert!(
        filters.contains("chrome.users.*")
            && filters.contains("chrome.users.apps.*")
            && filters.contains("chrome.users.recommended.*"),
        "expected leaf-only sub-namespace filters, saw {filters:?}"
    );

    let apps_ou = snapshot
        .org_units
        .iter()
        .find(|ou| ou.org_unit.org_unit_id == "03phapps")
        .unwrap()
        .clone();
    let apps_eval = evaluate(
        &Snapshot {
            org_units: vec![apps_ou],
        },
        &configured_params(&[AD_BLOCKER_ID], &[]),
    );
    assert_eq!(apps_eval.outcome, Outcome::Passed);

    let rec_ou = snapshot
        .org_units
        .iter()
        .find(|ou| ou.org_unit.org_unit_id == "03phrec")
        .unwrap()
        .clone();
    let rec_eval = evaluate(
        &Snapshot {
            org_units: vec![rec_ou],
        },
        &configured_params(&[AD_BLOCKER_ID], &[]),
    );
    assert_eq!(rec_eval.outcome, Outcome::Failed);
    assert!(rec_eval.non_compliant_ous[0].violations.iter().any(|v| {
        matches!(
            v,
            Violation::RecommendedOnlyPolicy(s)
                if s == "chrome.users.recommended.SafeBrowsingProtectionLevel"
        )
    }));
}
