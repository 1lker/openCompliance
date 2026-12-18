//! Default code security configurations: pass (`all` default and split `public` +
//! `private_and_internal` defaults with all in-scope repos applied to configurations enabling
//! every required feature), fail (missing class, disabled/not_set required feature on a default
//! or applied configuration, detached/removed/failed/removed_by_enterprise/unattached repo),
//! insufficient evidence (missing `organization_administration`, 403 refusal, 401 auth failure,
//! incomplete paging, unset/empty required features, omitted required feature, unresolvable
//! configuration ID, `attaching`/`updating` repo), offline receipt replay with checked arithmetic
//! and tamper rejection, bounded export trimming, and synthetic GitHub / router integration.

use open_compliance_connectors::test_settings::{Settings, Value as SettingValue};
use open_compliance_core::canonical_json::hex_lower;

use super::*;
use crate::{
    connector_contract::{CheckResult, portable},
    github_tests::code_security::{
        self, CodeSecurityFacts, Configuration, DefaultConfiguration, RepositoryAttachment,
    },
};

const WORKSPACE: &str = "northwind";

fn org_target() -> Target {
    Target {
        id: "9001".to_owned(),
        name: "northwind".to_owned(),
    }
}

fn repo(id: u64, full_name: &str) -> SelectedRepository {
    SelectedRepository::fixture(NonZeroU64::new(id).unwrap(), full_name)
}

fn settings(features: Option<&[&str]>) -> Settings {
    let unset = Settings::defaults(code_security::PARAMETERS.parameters);
    match features {
        None => unset,
        Some(names) => unset.with(
            code_security::REQUIRED_FEATURES.key,
            code_security::REQUIRED_FEATURES.normalized(SettingValue::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
            }),
        ),
    }
}

fn config(id: u64, name: &str, features: [Option<&str>; 5]) -> Configuration {
    let [
        secret_scanning,
        push_protection,
        code_scanning,
        dependabot_alerts,
        dependabot_updates,
    ] = features;
    Configuration {
        id,
        name: name.to_owned(),
        target_type: Some("organization".to_owned()),
        enforcement: Some("enforced".to_owned()),
        secret_scanning: secret_scanning.map(str::to_owned),
        secret_scanning_push_protection: push_protection.map(str::to_owned),
        code_scanning_default_setup: code_scanning.map(str::to_owned),
        dependabot_alerts: dependabot_alerts.map(str::to_owned),
        dependabot_security_updates: dependabot_updates.map(str::to_owned),
    }
}

fn all_enabled_config(id: u64, name: &str) -> Configuration {
    config(id, name, [Some("enabled"); 5])
}

fn default_cfg(scope: &str, configuration: Configuration) -> DefaultConfiguration {
    DefaultConfiguration {
        default_for_new_repos: scope.to_owned(),
        configuration,
    }
}

fn attachment(
    repository_id: u64,
    full_name: &str,
    configuration_id: u64,
    status: &str,
) -> RepositoryAttachment {
    RepositoryAttachment {
        repository_id,
        full_name: full_name.to_owned(),
        configuration_id,
        status: status.to_owned(),
    }
}

fn judged(
    facts: &CodeSecurityFacts,
    selected: &[SelectedRepository],
    settings: &Settings,
) -> CheckResult {
    let now = chrono::Utc::now();
    code_security::result(WORKSPACE, org_target(), facts, selected, settings, now, now)
}

fn replayed(result: &CheckResult) -> Outcome {
    portable::export(WORKSPACE, result)
        .unwrap()
        .replay_judged(
            test_catalog::replayable_rules(),
            &test_catalog::replay_judges(),
        )
        .unwrap()
        .outcome
}

fn config_json(
    id: u64,
    name: &str,
    target_type: Option<&str>,
    enforcement: Option<&str>,
    features: [&str; 5],
) -> Value {
    let [
        secret_scanning,
        push_protection,
        code_scanning,
        dependabot_alerts,
        dependabot_updates,
    ] = features;
    json!({
        "id": id,
        "name": name,
        "target_type": target_type,
        "enforcement": enforcement,
        "secret_scanning": secret_scanning,
        "secret_scanning_push_protection": push_protection,
        "code_scanning_default_setup": code_scanning,
        "dependabot_alerts": dependabot_alerts,
        "dependabot_security_updates": dependabot_updates
    })
}

fn attachment_json(repo_id: u64, full_name: &str, status: &str) -> Value {
    json!({
        "status": status,
        "repository": {
            "id": repo_id,
            "full_name": full_name
        }
    })
}

#[test]
fn missing_permission_refused_auth_and_incomplete_paging_are_insufficient_evidence() {
    let required = settings(Some(&["secret_scanning"]));
    let selected = vec![repo(101, "northwind/payments-api")];

    // Unaccepted organization_administration names the permission.
    let missing = Gap::missing(ORGANIZATION_ADMINISTRATION);
    let no_perm = CodeSecurityFacts {
        defaults: Err(missing),
        configurations: Err(missing),
        attachments: Err(missing),
    };
    let result = judged(&no_perm, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(result.observations().iter().any(|obs| {
        obs.key
            == format!(
                "{}{ORGANIZATION_ADMINISTRATION}",
                run::MISSING_PERMISSION_KEY
            )
            && obs.detail == ORGANIZATION_ADMINISTRATION
    }));

    // 403 refusal when App permission WAS accepted: MissingPermission without manifest gap key.
    let refused = Gap::because(CoverageReason::MissingPermission);
    let forbidden = CodeSecurityFacts {
        defaults: Err(refused),
        configurations: Ok(Vec::new()),
        attachments: Ok(Vec::new()),
    };
    let result = judged(&forbidden, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::MissingPermission]
    );
    assert!(
        !result
            .observations()
            .iter()
            .any(|obs| obs.key.starts_with(run::MISSING_PERMISSION_KEY))
    );

    // 401 expired/rejected credential: SourceUnavailable, NEVER MissingPermission.
    let auth_gap = Gap::authentication();
    let expired = CodeSecurityFacts {
        defaults: Err(auth_gap),
        configurations: Err(auth_gap),
        attachments: Err(auth_gap),
    };
    let result = judged(&expired, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    // Incomplete paging or rate limit on any listing -> InsufficientEvidence, never Pass.
    let cfg = all_enabled_config(1, "Org baseline");
    for gap in [
        Gap::because(CoverageReason::PaginationGap),
        Gap::because(CoverageReason::RateLimit),
        Gap::because(CoverageReason::SourceUnavailable),
    ] {
        let incomplete_attachments = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg("all", cfg.clone())]),
            configurations: Ok(vec![cfg.clone()]),
            attachments: Err(gap),
        };
        let result = judged(&incomplete_attachments, &selected, &required);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{gap:?}");
        assert_eq!(
            result.collection().coverage.reasons(),
            &[gap.reason],
            "{gap:?}"
        );
    }
}

#[test]
fn offline_replay_enforces_checked_arithmetic_and_rejects_tampered_inputs_or_settings() {
    let valid_settings = settings(Some(&["secret_scanning"]));
    let replay_with = |judged: Value, recorded_settings: Settings| {
        (code_security::JUDGE.judge)(&portable::Judged {
            settings: recorded_settings,
            judged: &judged,
            finished_at: chrono::Utc::now(),
        })
    };

    let valid_default = json!({
        "defaultForNewRepos": "all",
        "id": 1,
        "name": "Baseline",
        "targetType": "organization",
        "enforcement": "enforced",
        "secretScanning": "enabled",
        "secretScanningPushProtection": "enabled",
        "codeScanningDefaultSetup": "enabled",
        "dependabotAlerts": "enabled",
        "dependabotSecurityUpdates": "enabled"
    });
    let valid_applied = json!({
        "id": 1,
        "name": "Baseline",
        "repositoryCount": 2,
        "secretScanning": "enabled",
        "secretScanningPushProtection": "enabled",
        "codeScanningDefaultSetup": "enabled",
        "dependabotAlerts": "enabled",
        "dependabotSecurityUpdates": "enabled"
    });
    let weak_applied = json!({
        "id": 2,
        "name": "Legacy",
        "repositoryCount": 1,
        "secretScanning": "disabled",
        "secretScanningPushProtection": "enabled",
        "codeScanningDefaultSetup": "enabled",
        "dependabotAlerts": "enabled",
        "dependabotSecurityUpdates": "enabled"
    });
    let omitted_feature_applied = json!({
        "id": 3,
        "name": "Partial",
        "repositoryCount": 1,
        "secretScanning": null,
        "secretScanningPushProtection": "enabled",
        "codeScanningDefaultSetup": "enabled",
        "dependabotAlerts": "enabled",
        "dependabotSecurityUpdates": "enabled"
    });

    assert_eq!(
        replay_with(
            json!({
                "complete": true,
                "defaults": [valid_default],
                "attachments": {
                    "inScope": 2,
                    "applied": 2,
                    "unresolved": 0,
                    "transitional": 0,
                    "failed": 0
                },
                "appliedConfigurations": [valid_applied]
            }),
            valid_settings.clone()
        ),
        Some(Outcome::Passed)
    );
    assert_eq!(
        replay_with(
            json!({
                "complete": true,
                "defaults": [valid_default],
                "attachments": {
                    "inScope": 1,
                    "applied": 1,
                    "unresolved": 0,
                    "transitional": 0,
                    "failed": 0
                },
                "appliedConfigurations": [weak_applied]
            }),
            valid_settings.clone()
        ),
        Some(Outcome::Failed)
    );
    assert_eq!(
        replay_with(
            json!({
                "complete": true,
                "defaults": [valid_default],
                "attachments": {
                    "inScope": 1,
                    "applied": 1,
                    "unresolved": 0,
                    "transitional": 0,
                    "failed": 0
                },
                "appliedConfigurations": [omitted_feature_applied]
            }),
            valid_settings.clone()
        ),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(
        replay_with(
            json!({
                "complete": true,
                "defaults": [valid_default],
                "attachments": {
                    "inScope": 1,
                    "applied": 0,
                    "unresolved": 1,
                    "transitional": 0,
                    "failed": 0
                },
                "appliedConfigurations": []
            }),
            valid_settings.clone()
        ),
        Some(Outcome::InsufficientEvidence)
    );
    assert_eq!(
        replay_with(
            json!({
                "complete": true,
                "defaults": [valid_default],
                "attachments": {
                    "inScope": 3,
                    "applied": 3,
                    "unresolved": 0,
                    "transitional": 0,
                    "failed": 0
                },
                "appliedConfigurations": [],
                "omittedApplied": {
                    "configurationCount": 2,
                    "repositoryCount": 3,
                    "secretScanning": "not_enabled",
                    "secretScanningPushProtection": "enabled",
                    "codeScanningDefaultSetup": "enabled",
                    "dependabotAlerts": "enabled",
                    "dependabotSecurityUpdates": "enabled"
                }
            }),
            valid_settings.clone()
        ),
        Some(Outcome::Failed)
    );
    assert_eq!(
        replay_with(
            json!({
                "complete": false,
                "defaults": [],
                "attachments": null,
                "appliedConfigurations": []
            }),
            valid_settings.clone()
        ),
        Some(Outcome::InsufficientEvidence)
    );

    // Forged passing outcome in a portable bundle whose applied configuration disables a
    // required feature MUST be rejected by replay_judged even with a freshly computed check ID.
    use sha2::{Digest as _, Sha256};

    let strong_default = all_enabled_config(1, "Baseline");
    let weak_non_default = config(
        2,
        "Legacy",
        [
            Some("disabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
        ],
    );
    let failing_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default, weak_non_default]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            2,
            "attached",
        )]),
    };
    let failing_result = judged(
        &failing_facts,
        &[repo(101, "northwind/payments-api")],
        &valid_settings,
    );
    assert_eq!(failing_result.failing_resources().len(), 1);
    assert_eq!(
        failing_result.failing_resources()[0].id,
        "github-repository/101"
    );
    let mut missing_default = failing_facts.clone();
    missing_default.defaults = Ok(Vec::new());
    let mixed = judged(
        &missing_default,
        &[repo(101, "northwind/payments-api")],
        &valid_settings,
    );
    assert_eq!(mixed.outcome(), Outcome::Failed);
    assert!(mixed.failing_resources().is_empty());
    let readdress = |bundle: &mut portable::Bundle| {
        let mut canonical = bundle.record.clone();
        canonical.sort_all_objects();
        let address = Sha256::digest(serde_json::to_vec(&canonical).unwrap());
        bundle.check_id = format!(
            "{}-{}",
            rules::DEFAULT_CODE_SECURITY_CONFIGURATION.check_prefix,
            hex_lower(address)
        );
    };
    let mut forged = portable::export(WORKSPACE, &failing_result).unwrap();
    forged.record["outcome"] = json!("passed");
    readdress(&mut forged);
    assert!(
        forged
            .replay_judged(
                test_catalog::replayable_rules(),
                &test_catalog::replay_judges(),
            )
            .is_err()
    );
    // Restoring the true outcome with the same readdressing passes replay_judged, proving the
    // rejection above came from the offline judge rather than a digest mismatch.
    forged.record["outcome"] = json!("failed");
    readdress(&mut forged);
    assert_eq!(
        forged
            .replay_judged(
                test_catalog::replayable_rules(),
                &test_catalog::replay_judges(),
            )
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // Impossible counts, integer overflow, inconsistent completeness/config states, and invalid
    // fields are refused.
    for invalid in [
        // Sum mismatch.
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 3,
                "applied": 1,
                "unresolved": 0,
                "transitional": 1,
                "failed": 0
            },
            "appliedConfigurations": [{
                "id": 1,
                "name": "Baseline",
                "repositoryCount": 1,
                "secretScanning": "enabled",
                "secretScanningPushProtection": "enabled",
                "codeScanningDefaultSetup": "enabled",
                "dependabotAlerts": "enabled",
                "dependabotSecurityUpdates": "enabled"
            }]
        }),
        // Overflow in checked_add.
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 0,
                "applied": usize::MAX,
                "unresolved": 0,
                "transitional": 1,
                "failed": 0
            },
            "appliedConfigurations": []
        }),
        // Applied count does not match appliedConfigurations sum (hiding applied configs).
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 1,
                "applied": 1,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": []
        }),
        // Applied configuration with zero repositories.
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [{
                "id": 2,
                "name": "Empty",
                "repositoryCount": 0,
                "secretScanning": "enabled",
                "secretScanningPushProtection": "enabled",
                "codeScanningDefaultSetup": "enabled",
                "dependabotAlerts": "enabled",
                "dependabotSecurityUpdates": "enabled"
            }]
        }),
        // Applied configuration contradicting default with the same ID.
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 1,
                "applied": 1,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [{
                "id": 1,
                "name": "Baseline",
                "repositoryCount": 1,
                "secretScanning": "disabled",
                "secretScanningPushProtection": "enabled",
                "codeScanningDefaultSetup": "enabled",
                "dependabotAlerts": "enabled",
                "dependabotSecurityUpdates": "enabled"
            }]
        }),
        // Duplicate or unsorted appliedConfigurations IDs.
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 2,
                "applied": 2,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [
                {
                    "id": 2,
                    "name": "B",
                    "repositoryCount": 1,
                    "secretScanning": "enabled",
                    "secretScanningPushProtection": "enabled",
                    "codeScanningDefaultSetup": "enabled",
                    "dependabotAlerts": "enabled",
                    "dependabotSecurityUpdates": "enabled"
                },
                {
                    "id": 1,
                    "name": "Baseline",
                    "repositoryCount": 1,
                    "secretScanning": "enabled",
                    "secretScanningPushProtection": "enabled",
                    "codeScanningDefaultSetup": "enabled",
                    "dependabotAlerts": "enabled",
                    "dependabotSecurityUpdates": "enabled"
                }
            ]
        }),
        // Invalid omittedApplied (configurationCount = 0 or repositoryCount < configurationCount).
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [],
            "omittedApplied": {
                "configurationCount": 0,
                "repositoryCount": 0,
                "secretScanning": "enabled",
                "secretScanningPushProtection": "enabled",
                "codeScanningDefaultSetup": "enabled",
                "dependabotAlerts": "enabled",
                "dependabotSecurityUpdates": "enabled"
            }
        }),
        json!({
            "complete": true,
            "defaults": [valid_default],
            "attachments": {
                "inScope": 1,
                "applied": 1,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [],
            "omittedApplied": {
                "configurationCount": 2,
                "repositoryCount": 1,
                "secretScanning": "enabled",
                "secretScanningPushProtection": "enabled",
                "codeScanningDefaultSetup": "enabled",
                "dependabotAlerts": "enabled",
                "dependabotSecurityUpdates": "enabled"
            }
        }),
        // Complete without attachments summary.
        json!({
            "complete": true,
            "defaults": [],
            "attachments": null,
            "appliedConfigurations": []
        }),
        // Incomplete carrying defaults, attachments, or appliedConfigurations.
        json!({
            "complete": false,
            "defaults": [valid_default],
            "attachments": null,
            "appliedConfigurations": []
        }),
        json!({
            "complete": false,
            "defaults": [],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": []
        }),
        json!({
            "complete": false,
            "defaults": [],
            "attachments": null,
            "appliedConfigurations": [weak_applied]
        }),
        // Duplicate (defaultForNewRepos, id).
        json!({
            "complete": true,
            "defaults": [valid_default, valid_default],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": []
        }),
        // Undocumented enum values or unknown fields.
        json!({
            "complete": true,
            "defaults": [{
                "defaultForNewRepos": "bogus",
                "id": 1,
                "name": "Baseline",
                "targetType": null,
                "enforcement": null,
                "secretScanning": "enabled",
                "secretScanningPushProtection": null,
                "codeScanningDefaultSetup": null,
                "dependabotAlerts": null,
                "dependabotSecurityUpdates": null
            }],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": []
        }),
        json!({
            "complete": true,
            "defaults": [],
            "attachments": {
                "inScope": 0,
                "applied": 0,
                "unresolved": 0,
                "transitional": 0,
                "failed": 0
            },
            "appliedConfigurations": [],
            "extra": true
        }),
    ] {
        assert_eq!(
            replay_with(invalid.clone(), valid_settings.clone()),
            None,
            "{invalid}"
        );
    }

    // Missing or unnormalized/invalid settings are refused on replay.
    let valid_judged = json!({
        "complete": true,
        "defaults": [valid_default],
        "attachments": {
            "inScope": 1,
            "applied": 1,
            "unresolved": 0,
            "transitional": 0,
            "failed": 0
        },
        "appliedConfigurations": [{
            "id": 1,
            "name": "Baseline",
            "repositoryCount": 1,
            "secretScanning": "enabled",
            "secretScanningPushProtection": "enabled",
            "codeScanningDefaultSetup": "enabled",
            "dependabotAlerts": "enabled",
            "dependabotSecurityUpdates": "enabled"
        }]
    });
    assert_eq!(
        replay_with(valid_judged.clone(), Settings::new(Vec::new())),
        None
    );
    let unnormalized = Settings::defaults(code_security::PARAMETERS.parameters).with(
        code_security::REQUIRED_FEATURES.key,
        SettingValue::Names {
            names: vec!["Secret_Scanning".to_owned()],
        },
    );
    assert_eq!(replay_with(valid_judged.clone(), unnormalized), None);
    let unknown_feature = Settings::defaults(code_security::PARAMETERS.parameters).with(
        code_security::REQUIRED_FEATURES.key,
        SettingValue::Names {
            names: vec!["not_a_feature".to_owned()],
        },
    );
    assert_eq!(replay_with(valid_judged, unknown_feature), None);
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_COLLECTION_POLICY_TEST_DATABASE_URL"]
async fn run_now_evaluates_code_security_configuration_and_replays_offline_after_setting_changes() {
    use super::alerts::{latest_check, replay_export};

    let rule = rules::DEFAULT_CODE_SECURITY_CONFIGURATION.id;
    let source = Synthetic::new(&EVERY);
    let enabled_cfg = config_json(
        1,
        "Northwind baseline",
        Some("organization"),
        Some("enforced"),
        ["enabled"; 5],
    );
    source.with(|github| {
        github.code_security_defaults = vec![json!({
            "default_for_new_repos": "all",
            "configuration": enabled_cfg.clone()
        })];
        github.code_security_configurations = vec![enabled_cfg.clone()];
        github.code_security_repositories.insert(
            1,
            vec![attachment_json(
                REPOSITORY,
                "northwind/payments-api",
                "enforced",
            )],
        );
    });
    let test = &harness(&source).await;
    let run = || async move {
        let (status, report) = test
            .run_now(&test.operator, "operator", &test.workspace)
            .await;
        assert_eq!(status, StatusCode::OK, "{report}");
        outcome_by_rule(&report["organization"])[rule].clone()
    };
    let set = |change: Value| async move {
        let (status, body) = call(
            &test.router,
            &test.operator,
            Method::PUT,
            &format!("/api/test-catalog/{rule}/settings/required_features"),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };

    // Unset required features -> insufficient_evidence.
    assert_eq!(run().await, "insufficient_evidence");

    // Unknown feature name rejected with 400.
    let (status, _) = call(
        &test.router,
        &test.operator,
        Method::PUT,
        &format!("/api/test-catalog/{rule}/settings/required_features"),
        Some(json!({"state": "operator", "value": {"kind": "names", "names": ["bogus_feature"]}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Mixed-case valid feature names normalize and pass.
    set(json!({
        "state": "operator",
        "value": {"kind": "names", "names": ["Secret_Scanning", "DEPENDABOT_ALERTS"]}
    }))
    .await;
    assert_eq!(run().await, "passed");
    let passed = latest_check(test, rule).await;

    // Disabling a required feature on a non-default configuration applied to a selected
    // repository fails even while the org default enables every required feature.
    let weak_custom = config_json(
        2,
        "Legacy opt-out",
        Some("organization"),
        Some("unenforced"),
        ["enabled", "enabled", "enabled", "disabled", "enabled"],
    );
    source.with(|github| {
        github.code_security_configurations = vec![enabled_cfg.clone(), weak_custom];
        github.code_security_repositories.clear();
        github.code_security_repositories.insert(
            2,
            vec![attachment_json(
                REPOSITORY,
                "northwind/payments-api",
                "attached",
            )],
        );
    });
    assert_eq!(run().await, "failed");
    let failed_applied = latest_check(test, rule).await;

    // Disabling a required feature on the default configuration also fails.
    let weak_cfg = config_json(
        1,
        "Northwind baseline",
        Some("organization"),
        Some("enforced"),
        ["enabled", "enabled", "enabled", "disabled", "enabled"],
    );
    source.with(|github| {
        github.code_security_defaults = vec![json!({
            "default_for_new_repos": "all",
            "configuration": weak_cfg
        })];
        github.code_security_configurations = vec![weak_cfg];
        github.code_security_repositories.clear();
        github.code_security_repositories.insert(
            1,
            vec![attachment_json(
                REPOSITORY,
                "northwind/payments-api",
                "enforced",
            )],
        );
    });
    assert_eq!(run().await, "failed");
    let failed = latest_check(test, rule).await;

    // Clearing the live setting leaves recorded receipts replaying offline to their own verdicts.
    set(json!({"state": "cleared"})).await;
    assert_eq!(replay_export(test, &passed).await.outcome, Outcome::Passed);
    assert_eq!(
        replay_export(test, &failed_applied).await.outcome,
        Outcome::Failed
    );
    assert_eq!(replay_export(test, &failed).await.outcome, Outcome::Failed);

    test.server.abort();
}
