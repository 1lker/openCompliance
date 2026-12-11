use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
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
    routing::{get, post},
};
use serde_json::{Value, json};

use super::{
    OrgUnit, OuPolicies, Parameters, ResolvedPolicy, Snapshot, Violation, evaluate,
    is_recommended_policy, normalize_extension_id, schema_filters_for, valid_extension_id,
    valid_policy_schema,
};
use crate::google_workspace::{
    CHROME_POLICY_SCOPE, ORGUNIT_SCOPE, Outcome, SourceError,
    constants::{
        CHROME_POLICY_CORE_SCHEMA_FILTERS, ISM_1412_DEFAULT_REQUIRED_POLICY_SCHEMAS,
        ISM_1485_DEFAULT_AD_BLOCKER_EXTENSION_IDS, SCHEMA_ADS_INTRUSIVE,
        SCHEMA_ALLOW_OUTDATED_PLUGINS, SCHEMA_ALWAYS_AUTHORIZE_PLUGINS, SCHEMA_APPS_INSTALL_TYPE,
        SCHEMA_DEFAULT_PLUGINS_SETTING, SCHEMA_EXTENSION_BLOCKLIST, SCHEMA_EXTENSION_FORCELIST,
        SCHEMA_EXTENSION_SETTINGS, SCHEMA_SAFE_BROWSING_ENABLED,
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
            json!({ "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }),
        ),
        policy(
            ou_id,
            SCHEMA_SITE_PER_PROCESS,
            json!({ "sitePerProcess": true }),
        ),
        policy(
            ou_id,
            SCHEMA_ADS_INTRUSIVE,
            json!({ "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }),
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
                json!({ "safeBrowsingProtectionLevel": "STANDARD_PROTECTION" }),
            ),
            policy(
                "ou-2",
                SCHEMA_SITE_PER_PROCESS,
                json!({ "sitePerProcess": true }),
            ),
            policy(
                "ou-2",
                SCHEMA_ADS_INTRUSIVE,
                json!({ "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }),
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
        json!({ "adsSettingForIntrusiveAdsSites": "ALLOW_ADS" }),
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
        json!({ "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }),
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
        json!({ "adsSettingForIntrusiveAdsSites": "ALLOW_ADS" }),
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
            get(
                async |Query(query): Query<HashMap<String, String>>, headers: HeaderMap| {
                    assert_eq!(headers["authorization"], "Bearer fixture-access");
                    assert_eq!(query["orgUnitPath"], "/");
                    assert_eq!(query["type"], "all_including_parent");
                    assert_eq!(
                        query["fields"],
                        "organizationUnits(orgUnitId,orgUnitPath,name)"
                    );
                    Json(json!({
                        "organizationUnits": [
                            { "orgUnitId": "id:03phroot", "orgUnitPath": "/", "name": "Root" },
                            { "orgUnitId": "03pheng", "orgUnitPath": "/Engineering", "name": "Eng" }
                        ]
                    }))
                },
            ),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(async move |Json(body): Json<Value>| {
                let target = body["policyTargetKey"]["targetResource"].as_str().unwrap();
                let filter = body["policySchemaFilter"].as_str().unwrap();
                assert!(
                    CHROME_POLICY_CORE_SCHEMA_FILTERS.contains(&filter),
                    "unexpected filter {filter}"
                );
                match (
                    target,
                    filter,
                    body.get("pageToken").and_then(Value::as_str),
                ) {
                    ("orgunits/03phroot", "chrome.users.*", None) => Json(json!({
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
                    ("orgunits/03phroot", "chrome.users.*", Some("empty")) => {
                        Json(json!({ "nextPageToken": "p2" })).into_response()
                    }
                    ("orgunits/03phroot", "chrome.users.*", Some("p2")) => {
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
                                    "value": { "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }
                                }
                            }]
                        }))
                        .into_response()
                    }
                    (_, _, None) => Json(json!({ "resolvedPolicies": [] })).into_response(),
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

#[test]
fn accepts_forced_and_pin_to_toolbar_and_extension_settings_removed_mode() {
    // 283-26: FORCED_AND_PIN_TO_TOOLBAR is mandatory and non-removable; NORMAL_AND_PIN_TO_TOOLBAR
    // still lets users disable the extension and fails.
    // 283-35: ExtensionSettings "*": { "installation_mode": "removed" } is strictly stronger than
    // "blocked" and satisfies default extension blocking.
    let mut pinned = OuPolicies {
        org_unit: org_unit("ou-pin", "/Pinned"),
        policies: vec![
            policy(
                "ou-pin",
                SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
                json!({ "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION" }),
            ),
            policy(
                "ou-pin",
                SCHEMA_SITE_PER_PROCESS,
                json!({ "sitePerProcess": true }),
            ),
            policy(
                "ou-pin",
                SCHEMA_ADS_INTRUSIVE,
                json!({ "adsSettingForIntrusiveAdsSites": "BLOCK_ADS" }),
            ),
            policy(
                "ou-pin",
                SCHEMA_EXTENSION_SETTINGS,
                json!({
                    "extensionSettings": {
                        "*": { "installation_mode": "removed" }
                    }
                }),
            ),
            app_install_policy("ou-pin", AD_BLOCKER_ID, "FORCED_AND_PIN_TO_TOOLBAR"),
        ],
    };
    let params = configured_params(&[AD_BLOCKER_ID], &[]);
    let eval = evaluate(
        &Snapshot {
            org_units: vec![pinned.clone()],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Passed);

    // NORMAL_AND_PIN_TO_TOOLBAR is user-removable and must still fail.
    pinned.policies[4] = app_install_policy("ou-pin", AD_BLOCKER_ID, "NORMAL_AND_PIN_TO_TOOLBAR");
    let eval = evaluate(
        &Snapshot {
            org_units: vec![pinned],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .contains(&Violation::AdBlockerNotForceInstalled)
    );
}

#[test]
fn recommended_only_fails_only_for_enforced_security_policies_not_ux_preferences() {
    // 283-27 / Decision 7: non-security UX recommended policies (HomepageLocation,
    // BookmarkBarEnabled) must NOT fail a compliant OU.
    let mut ux_rec = compliant_policies("ou-1");
    ux_rec.push(policy(
        "ou-1",
        "chrome.users.recommended.HomepageLocation",
        json!({ "homepageLocation": "https://intranet.example" }),
    ));
    ux_rec.push(policy(
        "ou-1",
        "chrome.users.recommended.BookmarkBarEnabled",
        json!({ "bookmarkBarEnabled": true }),
    ));
    let params = configured_params(&[AD_BLOCKER_ID], &[]);
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: ux_rec,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Passed);

    // Chrome Policy API `*PolicyMode: "RECOMMENDED"` on a core security schema fails.
    let mut mode_rec = compliant_policies("ou-1");
    mode_rec[0] = policy(
        "ou-1",
        SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
        json!({
            "safeBrowsingProtectionLevel": "ENHANCED_PROTECTION",
            "safeBrowsingProtectionLevelCategoryItemPolicyMode": "RECOMMENDED"
        }),
    );
    assert!(is_recommended_policy(&mode_rec[0]));
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: mode_rec,
            }],
        },
        &params,
    );
    assert_eq!(eval.outcome, Outcome::Failed);
    assert!(
        eval.non_compliant_ous[0]
            .violations
            .iter()
            .any(|v| matches!(
                v,
                Violation::RecommendedOnlyPolicy(s) if s == SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL
            ))
    );

    // Operator required schema set as recommended-only fails when required, but not when unrequired.
    let mut req_rec = compliant_policies("ou-1");
    req_rec.push(policy(
        "ou-1",
        "chrome.users.recommended.PasswordManagerEnabled",
        json!({ "passwordManagerEnabled": false }),
    ));
    let unrequired_eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: req_rec.clone(),
            }],
        },
        &configured_params(&[AD_BLOCKER_ID], &[]),
    );
    assert_eq!(unrequired_eval.outcome, Outcome::Passed);

    let required_eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: req_rec.clone(),
            }],
        },
        &configured_params(&[AD_BLOCKER_ID], &["chrome.users.PasswordManagerEnabled"]),
    );
    assert_eq!(required_eval.outcome, Outcome::Failed);
    assert!(
        required_eval.non_compliant_ous[0]
            .violations
            .iter()
            .any(|v| matches!(
                v,
                Violation::RecommendedOnlyPolicy(s)
                    if s == "chrome.users.recommended.PasswordManagerEnabled"
            ))
    );

    // When the same required schema is ALSO enforced as mandatory, mandatory wins in Chrome.
    req_rec.push(policy(
        "ou-1",
        "chrome.users.PasswordManagerEnabled",
        json!({ "passwordManagerEnabled": false }),
    ));
    let enforced_eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: req_rec,
            }],
        },
        &configured_params(&[AD_BLOCKER_ID], &["chrome.users.PasswordManagerEnabled"]),
    );
    assert_eq!(enforced_eval.outcome, Outcome::Passed);
}

#[test]
fn safe_browsing_protection_level_overrides_deprecated_safe_browsing_enabled() {
    // 283-28: SafeBrowsingProtectionLevel = NO_PROTECTION (or 0) must NOT fall back to deprecated
    // SafeBrowsingEnabled = true.
    for disabled_value in [
        json!({ "safeBrowsingProtectionLevel": "NO_PROTECTION" }),
        json!({ "safeBrowsingProtectionLevel": 0 }),
    ] {
        let mut policies = compliant_policies("ou-1");
        policies[0] = policy(
            "ou-1",
            SCHEMA_SAFE_BROWSING_PROTECTION_LEVEL,
            disabled_value,
        );
        policies.push(policy(
            "ou-1",
            SCHEMA_SAFE_BROWSING_ENABLED,
            json!({ "safeBrowsingEnabled": true }),
        ));
        let eval = evaluate(
            &Snapshot {
                org_units: vec![OuPolicies {
                    org_unit: org_unit("ou-1", "/"),
                    policies,
                }],
            },
            &configured_params(&[AD_BLOCKER_ID], &[]),
        );
        assert_eq!(eval.outcome, Outcome::Failed);
        assert!(
            eval.non_compliant_ous[0]
                .violations
                .contains(&Violation::SafeBrowsingNotEnforced)
        );
    }

    // When SafeBrowsingProtectionLevel is absent, legacy SafeBrowsingEnabled = true still works.
    let mut legacy_only = compliant_policies("ou-1");
    legacy_only[0] = policy(
        "ou-1",
        SCHEMA_SAFE_BROWSING_ENABLED,
        json!({ "safeBrowsingEnabled": true }),
    );
    let eval = evaluate(
        &Snapshot {
            org_units: vec![OuPolicies {
                org_unit: org_unit("ou-1", "/"),
                policies: legacy_only,
            }],
        },
        &configured_params(&[AD_BLOCKER_ID], &[]),
    );
    assert_eq!(eval.outcome, Outcome::Passed);
}

#[tokio::test]
async fn resolves_extra_operator_sub_namespaces_single_root_ou_and_bounded_concurrency() {
    // 283-12: extra operator sub-namespaces derived cleanly without duplicating core filters.
    assert_eq!(
        schema_filters_for(&[
            "chrome.users.PasswordManagerEnabled".to_owned(),
            "chrome.users.apps.ManagedConfiguration".to_owned(),
            "chrome.users.appsconfig.BlockExtensionsByPermission".to_owned(),
            "chrome.users.appsconfig.AppExtensionInstallSources".to_owned(),
        ]),
        vec![
            "chrome.users.*",
            "chrome.users.apps.*",
            "chrome.users.recommended.*",
            "chrome.users.appsconfig.*",
        ]
    );
    assert!(!valid_policy_schema("chrome.users..Bad"));
    assert!(!valid_policy_schema("chrome.users.Trailing."));

    // Q3 + 283-12 + 283-37: single root OU (zero sub-OUs) + extra operator sub-namespace +
    // bounded concurrency across multiple OUs.
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_post = in_flight.clone();
    let peak_post = peak_in_flight.clone();

    let org_units_json: Vec<Value> = (0..12)
        .map(|i| {
            let path = if i == 0 {
                "/".to_owned()
            } else {
                format!("/Unit-{i:02}")
            };
            json!({
                "orgUnitId": format!("id:03ph{i:02}"),
                "orgUnitPath": path,
                "name": format!("Unit {i:02}")
            })
        })
        .collect();
    let app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/orgunits",
            get(move |Query(query): Query<HashMap<String, String>>| {
                let org_units_json = org_units_json.clone();
                async move {
                    assert_eq!(query["orgUnitPath"], "/");
                    assert_eq!(query["type"], "all_including_parent");
                    assert_eq!(
                        query["fields"],
                        "organizationUnits(orgUnitId,orgUnitPath,name)"
                    );
                    Json(json!({ "organizationUnits": org_units_json }))
                }
            }),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(move |Json(body): Json<Value>| {
                let in_flight = in_flight_post.clone();
                let peak = peak_post.clone();
                async move {
                    let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(current, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let target = body["policyTargetKey"]["targetResource"]
                        .as_str()
                        .unwrap()
                        .to_owned();
                    let filter = body["policySchemaFilter"].as_str().unwrap();
                    let resolved = match filter {
                        "chrome.users.*" => vec![json!({
                            "targetKey": { "targetResource": target },
                            "value": {
                                "policySchema": SCHEMA_SITE_PER_PROCESS,
                                "value": { "sitePerProcess": true }
                            }
                        })],
                        "chrome.users.appsconfig.*" => vec![json!({
                            "targetKey": { "targetResource": target },
                            "value": {
                                "policySchema": "chrome.users.appsconfig.BlockExtensionsByPermission",
                                "value": { "blockedPermissions": ["debugger"] }
                            }
                        })],
                        _ => Vec::new(),
                    };
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    Json(json!({ "resolvedPolicies": resolved }))
                }
            }),
        );

    let directory = directory_serving(app)
        .await
        .with_backoff_unit(Duration::from_millis(1));
    let reading = directory
        .read_essential_eight_with_policy_schemas(
            "Cfixture",
            &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
            "fixture-access",
            &["chrome.users.appsconfig.BlockExtensionsByPermission".to_owned()],
        )
        .await;
    let snapshot = reading.chrome_policies.unwrap();
    assert_eq!(snapshot.org_units.len(), 12);
    assert_eq!(snapshot.org_units[0].org_unit.org_unit_path, "/");
    assert_eq!(snapshot.org_units[11].org_unit.org_unit_path, "/Unit-11");
    for ou in &snapshot.org_units {
        assert!(
            ou.policies
                .iter()
                .any(|p| p.policy_schema == "chrome.users.appsconfig.BlockExtensionsByPermission"),
            "missing extra sub-namespace policy on {}",
            ou.org_unit.org_unit_path
        );
    }
    assert!(peak_in_flight.load(Ordering::SeqCst) <= super::RESOLVE_CONCURRENCY);

    // Question 3: single-OU tenant with zero sub-OUs (only root "/") still returns root OU cleanly
    // when orgUnitPath=/ and type=all_including_parent are sent.
    let root_only_app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/orgunits",
            get(async |Query(query): Query<HashMap<String, String>>| {
                assert_eq!(query["orgUnitPath"], "/");
                assert_eq!(query["type"], "all_including_parent");
                assert_eq!(
                    query["fields"],
                    "organizationUnits(orgUnitId,orgUnitPath,name)"
                );
                Json(json!({
                    "organizationUnits": [
                        { "orgUnitId": "id:03phonlyroot", "orgUnitPath": "/", "name": "Root" }
                    ]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(async |Json(body): Json<Value>| {
                let target = body["policyTargetKey"]["targetResource"].as_str().unwrap();
                let filter = body["policySchemaFilter"].as_str().unwrap();
                if target == "orgunits/03phonlyroot" && filter == "chrome.users.*" {
                    Json(json!({
                        "resolvedPolicies": [{
                            "targetKey": { "targetResource": "orgunits/03phonlyroot" },
                            "value": {
                                "policySchema": SCHEMA_SITE_PER_PROCESS,
                                "value": { "sitePerProcess": true }
                            }
                        }]
                    }))
                } else {
                    Json(json!({ "resolvedPolicies": [] }))
                }
            }),
        );
    let root_only_dir = directory_serving(root_only_app).await;
    let root_only_snap = root_only_dir
        .read_essential_eight(
            "Cfixture",
            &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
            "fixture-access",
        )
        .await
        .chrome_policies
        .unwrap();
    assert_eq!(root_only_snap.org_units.len(), 1);
    assert_eq!(root_only_snap.org_units[0].org_unit.org_unit_path, "/");
    assert_eq!(
        root_only_snap.org_units[0].org_unit.org_unit_id,
        "03phonlyroot"
    );
    assert_eq!(root_only_snap.org_units[0].policies.len(), 1);
}

#[tokio::test]
async fn deployment_limit_propagates_across_chrome_policy_join_set_tasks() {
    let app = Router::new()
        .route(
            "/admin/directory/v1/customer/Cfixture/orgunits",
            get(async || {
                Json(json!({
                    "organizationUnits": [
                        { "orgUnitId": "id:03phroot", "orgUnitPath": "/", "name": "Root" }
                    ]
                }))
            }),
        )
        .route(
            "/v1/customers/Cfixture/policies:resolve",
            post(async || {
                Json(json!({
                    "resolvedPolicies": [{
                        "targetKey": { "targetResource": "orgunits/03phroot" },
                        "value": {
                            "policySchema": SCHEMA_SITE_PER_PROCESS,
                            "value": { "sitePerProcess": true },
                            "padding": "x".repeat(512)
                        }
                    }]
                }))
            }),
        );
    let dir = directory_serving(app).await;

    // Limit larger than the orgunits response (~95 bytes) but smaller than the policies:resolve
    // response (~650 bytes) proves the limit crosses the JoinSet::spawn worker boundary.
    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(256), async {
        let reading = dir
            .read_essential_eight(
                "Cfixture",
                &[ORGUNIT_SCOPE.to_owned(), CHROME_POLICY_SCOPE.to_owned()],
                "fixture-access",
            )
            .await;
        assert_eq!(reading.chrome_policies, Err(SourceError::ResponseTooLarge));
    })
    .await;
}
