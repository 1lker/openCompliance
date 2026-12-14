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

fn decided(
    facts: &CodeSecurityFacts,
    selected: &[SelectedRepository],
    settings: &Settings,
) -> Outcome {
    let result = judged(facts, selected, settings);
    assert_eq!(replayed(&result), result.outcome());
    assert!(
        !result
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    result.outcome()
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
fn all_default_and_split_defaults_pass_when_required_features_enabled_and_repos_applied() {
    let cfg_all = all_enabled_config(1, "Org baseline");
    let facts_all = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg_all.clone())]),
        configurations: Ok(vec![cfg_all]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 1, "attached"),
            attachment(102, "northwind/ledger", 1, "enforced"),
            attachment(103, "northwind/core", 1, "enterprise_enforced"),
            // Migrated repo: removed from an old config, currently attached to config 1.
            attachment(101, "northwind/payments-api", 99, "removed"),
            // Out-of-scope repo with detached/attaching status must not affect verdict.
            attachment(999, "northwind/sandbox", 1, "detached"),
            attachment(998, "northwind/scratch", 1, "attaching"),
        ]),
    };
    let selected = vec![
        repo(101, "northwind/payments-api"),
        repo(102, "northwind/ledger"),
        repo(103, "northwind/core"),
    ];
    let required = settings(Some(&[
        "secret_scanning",
        "secret_scanning_push_protection",
        "code_scanning_default_setup",
        "dependabot_alerts",
        "dependabot_security_updates",
    ]));

    let result = judged(&facts_all, &selected, &required);
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(replayed(&result), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );

    // Recorded evidence includes default metadata, all 5 features, repo statuses, and setting.
    let default_obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "default-all-1")
        .expect("default configuration recorded");
    for token in [
        "Org baseline",
        "ID 1",
        "all",
        "organization",
        "enforced",
        "secret_scanning=enabled",
        "secret_scanning_push_protection=enabled",
        "code_scanning_default_setup=enabled",
        "dependabot_alerts=enabled",
        "dependabot_security_updates=enabled",
    ] {
        assert!(
            default_obs.detail.contains(token),
            "{token}: {}",
            default_obs.detail
        );
    }
    for (repo_id, status) in [
        (101u64, "attached"),
        (102, "enforced"),
        (103, "enterprise_enforced"),
    ] {
        let obs = result
            .observations()
            .iter()
            .find(|obs| obs.key == format!("repository-{repo_id}"))
            .expect("in-scope repository recorded");
        assert!(obs.detail.contains(status), "{obs:?}");
    }
    assert!(result.observations().iter().any(
        |obs| obs.key == "setting-required_features" && obs.detail.contains("secret_scanning")
    ));

    // Split defaults covering public and private_and_internal separately; non-required features
    // may be disabled or not_set.
    let cfg_public = config(
        10,
        "Public default",
        [
            Some("enabled"),
            Some("enabled"),
            Some("disabled"),
            Some("enabled"),
            Some("not_set"),
        ],
    );
    let cfg_private = config(
        11,
        "Private default",
        [
            Some("enabled"),
            Some("enabled"),
            None,
            Some("enabled"),
            Some("disabled"),
        ],
    );
    let facts_split = CodeSecurityFacts {
        defaults: Ok(vec![
            default_cfg("public", cfg_public.clone()),
            default_cfg("private_and_internal", cfg_private.clone()),
        ]),
        configurations: Ok(vec![cfg_public, cfg_private]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            11,
            "enforced",
        )]),
    };
    let subset = settings(Some(&[
        "secret_scanning",
        "secret_scanning_push_protection",
        "dependabot_alerts",
    ]));
    assert_eq!(
        decided(
            &facts_split,
            &[repo(101, "northwind/payments-api")],
            &subset
        ),
        Outcome::Passed
    );

    // Zero selected repositories still checks defaults and passes when both classes are covered.
    assert_eq!(decided(&facts_split, &[], &subset), Outcome::Passed);
}

#[test]
fn applied_non_default_configuration_must_enable_every_required_feature() {
    let strong_default = all_enabled_config(1, "Org baseline");
    let weak_custom = config(
        2,
        "Legacy / Opt-out",
        [
            Some("disabled"),
            Some("not_set"),
            Some("enabled"),
            Some("disabled"),
            Some("enabled"),
        ],
    );
    let strong_custom = config(
        3,
        "Custom strict",
        [
            Some("enabled"),
            Some("enabled"),
            Some("disabled"),
            Some("enabled"),
            None,
        ],
    );
    let required = settings(Some(&[
        "secret_scanning",
        "secret_scanning_push_protection",
        "dependabot_alerts",
    ]));
    let selected = vec![repo(101, "northwind/payments-api")];

    // Review finding 322-2: strong default (ID 1) + selected repo attached/enforced to weak
    // non-default configuration (ID 2) MUST fail both live and on offline replay, naming the
    // repository, configuration, and failing features.
    for status in ["attached", "enforced", "enterprise_enforced"] {
        let weak_applied = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
            configurations: Ok(vec![strong_default.clone(), weak_custom.clone()]),
            attachments: Ok(vec![attachment(101, "northwind/payments-api", 2, status)]),
        };
        let result = judged(&weak_applied, &selected, &required);
        assert_eq!(result.outcome(), Outcome::Failed, "{status}");
        assert_eq!(replayed(&result), Outcome::Failed, "{status}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete,
            "{status}"
        );
        let obs = result
            .observations()
            .iter()
            .find(|obs| obs.key == "repository-101")
            .expect("failing repository observation recorded");
        for token in [
            "northwind/payments-api",
            "Legacy / Opt-out",
            "ID 2",
            status,
            "secret_scanning=disabled",
            "secret_scanning_push_protection=not_set",
            "dependabot_alerts=disabled",
        ] {
            assert!(
                obs.detail.contains(token),
                "{status}: {token}: {}",
                obs.detail
            );
        }
    }

    // Selected repo attached to a non-default configuration that DOES enable every required
    // feature passes both live and on replay, even when non-required features are disabled/absent.
    let strong_non_default = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default.clone(), weak_custom, strong_custom]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 3, "attached"),
            // Out-of-scope repo on weak config ID 2 must not affect verdict.
            attachment(999, "northwind/sandbox", 2, "attached"),
        ]),
    };
    let result = judged(&strong_non_default, &selected, &required);
    assert_eq!(result.outcome(), Outcome::Passed);
    assert_eq!(replayed(&result), Outcome::Passed);
    assert_eq!(
        result.collection().coverage.state(),
        CoverageState::Complete
    );
    let obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "repository-101")
        .expect("passing repository observation recorded");
    assert!(
        obs.detail.contains("Custom strict") && obs.detail.contains("ID 3"),
        "{}",
        obs.detail
    );

    // Weak non-default config with BOTH a disabled required feature and an omitted required
    // feature still fails (hard failure beats insufficient evidence), naming both.
    let mixed_weak = config(
        4,
        "Mixed weak",
        [
            Some("disabled"),
            Some("enabled"),
            Some("enabled"),
            None,
            Some("enabled"),
        ],
    );
    let mixed_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default, mixed_weak]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            4,
            "attached",
        )]),
    };
    let result = judged(&mixed_facts, &selected, &required);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&result), Outcome::Failed);
    let obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "repository-101")
        .expect("mixed weak repository observation recorded");
    for token in [
        "northwind/payments-api",
        "Mixed weak",
        "ID 4",
        "secret_scanning=disabled",
        "dependabot_alerts",
    ] {
        assert!(obs.detail.contains(token), "{token}: {}", obs.detail);
    }
}

#[test]
fn omitted_feature_or_unresolved_applied_configuration_is_insufficient_evidence() {
    let strong_default = all_enabled_config(1, "Org baseline");
    let partial_custom = config(
        2,
        "Partial custom",
        [
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
            None,
            Some("enabled"),
        ],
    );
    let selected = vec![repo(101, "northwind/payments-api")];
    let required = settings(Some(&["secret_scanning", "dependabot_alerts"]));

    // Applied configuration omits (null/absent) a required feature -> InsufficientEvidence
    // with SourceUnavailable, live and in replay.
    let omitted_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default.clone(), partial_custom]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            2,
            "attached",
        )]),
    };
    let result = judged(&omitted_facts, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    let obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "repository-101")
        .expect("omitted feature repository observation recorded");
    for token in [
        "northwind/payments-api",
        "Partial custom",
        "ID 2",
        "dependabot_alerts",
    ] {
        assert!(obs.detail.contains(token), "{token}: {}", obs.detail);
    }

    // When the omitted feature is NOT required, the same applied configuration passes.
    assert_eq!(
        decided(
            &omitted_facts,
            &selected,
            &settings(Some(&["secret_scanning"]))
        ),
        Outcome::Passed
    );

    // Applied configuration ID missing from org configurations list -> InsufficientEvidence
    // with SourceUnavailable, live and in replay.
    let unresolved_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default.clone()]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            99,
            "attached",
        )]),
    };
    let result = judged(&unresolved_facts, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    let obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "repository-101")
        .expect("unresolved repository observation recorded");
    assert!(
        obs.detail.contains("northwind/payments-api") && obs.detail.contains("99"),
        "{}",
        obs.detail
    );

    // Precedence: unresolved config ID alongside a hard failure (detached repo) MUST still Fail.
    let mixed_unresolved_and_failed = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default.clone())]),
        configurations: Ok(vec![strong_default.clone()]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 99, "attached"),
            attachment(102, "northwind/ledger", 1, "detached"),
        ]),
    };
    let two_repos = vec![
        repo(101, "northwind/payments-api"),
        repo(102, "northwind/ledger"),
    ];
    assert_eq!(
        decided(&mixed_unresolved_and_failed, &two_repos, &required),
        Outcome::Failed
    );

    // Inconsistent snapshot where defaults and configurations disagree on the same ID ->
    // InsufficientEvidence with SourceUnavailable.
    let conflicting_config = config(
        1,
        "Org baseline",
        [
            Some("disabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
        ],
    );
    let conflicting_snapshot = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", strong_default)]),
        configurations: Ok(vec![conflicting_config]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "attached",
        )]),
    };
    let result = judged(&conflicting_snapshot, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
}

#[test]
fn missing_default_class_or_disabled_or_not_set_required_feature_fails() {
    let required = settings(Some(&["secret_scanning", "dependabot_alerts"]));
    let selected = vec![repo(101, "northwind/payments-api")];
    let attached = vec![attachment(101, "northwind/payments-api", 1, "attached")];

    // No defaults at all.
    let no_defaults = CodeSecurityFacts {
        defaults: Ok(Vec::new()),
        configurations: Ok(vec![all_enabled_config(1, "Custom")]),
        attachments: Ok(attached.clone()),
    };
    assert_eq!(decided(&no_defaults, &selected, &required), Outcome::Failed);

    // Only one repository class covered (missing private_and_internal, or missing public, or none).
    for scope in ["public", "private_and_internal", "none"] {
        let one_class = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg(scope, all_enabled_config(1, "Partial"))]),
            configurations: Ok(vec![all_enabled_config(1, "Partial")]),
            attachments: Ok(attached.clone()),
        };
        assert_eq!(
            decided(&one_class, &selected, &required),
            Outcome::Failed,
            "{scope}"
        );
    }

    // Required feature disabled or not_set in an `all` default.
    for bad_state in ["disabled", "not_set"] {
        let cfg = config(
            1,
            "Weak default",
            [
                Some("enabled"),
                Some("enabled"),
                Some("enabled"),
                Some(bad_state),
                Some("enabled"),
            ],
        );
        let facts = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg("all", cfg.clone())]),
            configurations: Ok(vec![cfg]),
            attachments: Ok(attached.clone()),
        };
        assert_eq!(
            decided(&facts, &selected, &required),
            Outcome::Failed,
            "{bad_state}"
        );
    }

    // Required feature enabled in public default but not_set in private_and_internal default.
    let pub_cfg = all_enabled_config(1, "Public");
    let priv_cfg = config(
        2,
        "Private",
        [
            Some("not_set"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
        ],
    );
    let split_bad = CodeSecurityFacts {
        defaults: Ok(vec![
            default_cfg("public", pub_cfg.clone()),
            default_cfg("private_and_internal", priv_cfg.clone()),
        ]),
        configurations: Ok(vec![pub_cfg, priv_cfg]),
        attachments: Ok(attached),
    };
    assert_eq!(decided(&split_bad, &selected, &required), Outcome::Failed);
}

#[test]
fn non_applied_or_unattached_in_scope_repository_fails_and_beats_transitional() {
    let cfg = all_enabled_config(1, "Org baseline");
    let required = settings(Some(&["secret_scanning"]));
    let selected = vec![repo(101, "northwind/payments-api")];

    for bad_status in ["detached", "removed", "failed", "removed_by_enterprise"] {
        let facts = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg("all", cfg.clone())]),
            configurations: Ok(vec![cfg.clone()]),
            attachments: Ok(vec![attachment(
                101,
                "northwind/payments-api",
                1,
                bad_status,
            )]),
        };
        let result = judged(&facts, &selected, &required);
        assert_eq!(result.outcome(), Outcome::Failed, "{bad_status}");
        assert_eq!(replayed(&result), Outcome::Failed, "{bad_status}");
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.key == "repository-101" && obs.detail.contains(bad_status)),
            "{bad_status}"
        );
    }

    // In-scope repository absent from every configuration listing -> unattached -> Failed.
    let unattached = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg.clone())]),
        configurations: Ok(vec![cfg.clone()]),
        attachments: Ok(Vec::new()),
    };
    let result = judged(&unattached, &selected, &required);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed(&result), Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|obs| obs.key == "repository-101" && obs.detail.contains("unattached"))
    );

    // Precedence: one detached repo plus one attaching repo must still Fail.
    let mixed = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg.clone())]),
        configurations: Ok(vec![cfg.clone()]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 1, "detached"),
            attachment(102, "northwind/ledger", 1, "attaching"),
        ]),
    };
    let two_repos = vec![
        repo(101, "northwind/payments-api"),
        repo(102, "northwind/ledger"),
    ];
    assert_eq!(decided(&mixed, &two_repos, &required), Outcome::Failed);

    // Precedence: missing default class plus an updating repo must still Fail.
    let missing_class_and_updating = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("public", cfg.clone())]),
        configurations: Ok(vec![cfg]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "updating",
        )]),
    };
    assert_eq!(
        decided(&missing_class_and_updating, &selected, &required),
        Outcome::Failed
    );
}

#[test]
fn transitional_attachment_status_is_insufficient_evidence_with_complete_coverage() {
    let cfg = all_enabled_config(1, "Org baseline");
    let required = settings(Some(&["secret_scanning"]));
    let selected = vec![
        repo(101, "northwind/payments-api"),
        repo(102, "northwind/ledger"),
    ];

    for status in ["attaching", "updating"] {
        let facts = CodeSecurityFacts {
            defaults: Ok(vec![default_cfg("all", cfg.clone())]),
            configurations: Ok(vec![cfg.clone()]),
            attachments: Ok(vec![
                attachment(101, "northwind/payments-api", 1, "attached"),
                attachment(102, "northwind/ledger", 1, status),
            ]),
        };
        let result = judged(&facts, &selected, &required);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{status}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{status}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete,
            "{status}"
        );
        assert!(
            result
                .observations()
                .iter()
                .any(|obs| obs.key == "repository-102" && obs.detail.contains(status)),
            "{status}"
        );
    }

    // Transitional on config 2 overrides previously attached on config 1 because attachment is in flux.
    let migrating = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg.clone())]),
        configurations: Ok(vec![cfg]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 1, "attached"),
            attachment(101, "northwind/payments-api", 2, "attaching"),
        ]),
    };
    assert_eq!(
        decided(
            &migrating,
            &[repo(101, "northwind/payments-api")],
            &required
        ),
        Outcome::InsufficientEvidence
    );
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
fn unset_or_empty_required_features_and_missing_feature_field_are_insufficient_evidence() {
    let cfg = all_enabled_config(1, "Org baseline");
    let facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg.clone())]),
        configurations: Ok(vec![cfg]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "attached",
        )]),
    };
    let selected = vec![repo(101, "northwind/payments-api")];

    // Both Unset and confirmed empty (State::None) cannot pass.
    for setting in [settings(None), settings(Some(&[]))] {
        let result = judged(&facts, &selected, &setting);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Partial);
        assert_eq!(
            result.collection().coverage.reasons(),
            &[CoverageReason::SettingNotSet]
        );
        assert!(result.observations().iter().any(|obs| {
            obs.key == "setting-missing"
                && obs.detail.contains(code_security::REQUIRED_FEATURES.label)
        }));
    }

    // A required feature field omitted (null) by GitHub cannot pass.
    let missing_field_cfg = config(
        1,
        "Partial fields",
        [
            None,
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
            Some("enabled"),
        ],
    );
    let missing_field_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", missing_field_cfg.clone())]),
        configurations: Ok(vec![missing_field_cfg]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "attached",
        )]),
    };
    let res = judged(
        &missing_field_facts,
        &selected,
        &settings(Some(&["secret_scanning"])),
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&res), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    // When that omitted field is not required, the check passes.
    assert_eq!(
        decided(
            &missing_field_facts,
            &selected,
            &settings(Some(&["dependabot_alerts"]))
        ),
        Outcome::Passed
    );
}

#[test]
fn parameter_validation_normalizes_case_deduplicates_sorts_and_rejects_unknown_features() {
    let parameter = code_security::REQUIRED_FEATURES;
    assert!(parameter.default.is_none());
    let names = |items: &[&str]| SettingValue::Names {
        names: items.iter().map(|name| (*name).to_owned()).collect(),
    };

    assert!(parameter.accepts(&names(&[
        " Secret_Scanning ",
        "DEPENDABOT_ALERTS",
        "code_scanning_default_setup",
        "secret_scanning_push_protection",
        "dependabot_security_updates",
    ])));
    assert_eq!(
        parameter.normalized(names(&[
            " Secret_Scanning ",
            "dependabot_alerts",
            "SECRET_SCANNING",
        ])),
        names(&["dependabot_alerts", "secret_scanning"])
    );

    for invalid in [
        &["unknown_feature"][..],
        &["secret_scanning", "code_scanning"][..],
        &[""][..],
        &["   "][..],
    ] {
        assert!(!parameter.accepts(&names(invalid)), "{invalid:?}");
    }
}

#[test]
fn parsers_and_evaluator_reject_undocumented_values_and_inconsistent_snapshots() {
    // Global configuration with enforcement = null parses cleanly.
    let global_cfg = config_json(
        1,
        "GitHub recommended",
        Some("global"),
        None,
        ["enabled", "enabled", "not_set", "enabled", "enabled"],
    );
    assert!(code_security::parse_configuration(&global_cfg).is_some());
    assert!(
        code_security::parse_default(&json!({
            "default_for_new_repos": "all",
            "configuration": global_cfg
        }))
        .is_some()
    );
    assert!(
        code_security::parse_attachment(
            1,
            &attachment_json(101, "northwind/payments-api", "attached")
        )
        .is_some()
    );

    // Reject undocumented default_for_new_repos, feature states, statuses, and zero/blank IDs.
    assert!(
        code_security::parse_default(&json!({
            "default_for_new_repos": "internal_only",
            "configuration": global_cfg
        }))
        .is_none()
    );
    assert!(
        code_security::parse_configuration(&config_json(
            1,
            "Bad",
            Some("organization"),
            Some("enforced"),
            ["maybe", "enabled", "enabled", "enabled", "enabled"],
        ))
        .is_none()
    );
    assert!(
        code_security::parse_configuration(&config_json(
            0,
            "Zero id",
            Some("organization"),
            Some("enforced"),
            ["enabled"; 5],
        ))
        .is_none()
    );
    assert!(
        code_security::parse_attachment(
            1,
            &attachment_json(101, "northwind/payments-api", "mystery_status")
        )
        .is_none()
    );
    assert!(
        code_security::parse_attachment(
            0,
            &attachment_json(101, "northwind/payments-api", "attached")
        )
        .is_none()
    );

    // Direct facts with undocumented values or conflicting duplicates across pages -> Insufficient.
    let required = settings(Some(&["secret_scanning"]));
    let selected = vec![repo(101, "northwind/payments-api")];
    let good_cfg = all_enabled_config(1, "Baseline");

    let bad_scope = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("unexpected", good_cfg.clone())]),
        configurations: Ok(vec![good_cfg.clone()]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "attached",
        )]),
    };
    assert_eq!(
        decided(&bad_scope, &selected, &required),
        Outcome::InsufficientEvidence
    );

    let bad_status = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", good_cfg.clone())]),
        configurations: Ok(vec![good_cfg.clone()]),
        attachments: Ok(vec![attachment(
            101,
            "northwind/payments-api",
            1,
            "unknown_status",
        )]),
    };
    assert_eq!(
        decided(&bad_status, &selected, &required),
        Outcome::InsufficientEvidence
    );

    let conflicting_pages = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", good_cfg.clone())]),
        configurations: Ok(vec![good_cfg.clone()]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 1, "attached"),
            attachment(101, "northwind/payments-api", 1, "detached"),
        ]),
    };
    assert_eq!(
        decided(&conflicting_pages, &selected, &required),
        Outcome::InsufficientEvidence
    );

    // Identical duplicate across pages (benign page drift) deduplicates cleanly and passes.
    let benign_dup = CodeSecurityFacts {
        defaults: Ok(vec![
            default_cfg("all", good_cfg.clone()),
            default_cfg("all", good_cfg.clone()),
        ]),
        configurations: Ok(vec![good_cfg.clone(), good_cfg]),
        attachments: Ok(vec![
            attachment(101, "northwind/payments-api", 1, "attached"),
            attachment(101, "northwind/payments-api", 1, "attached"),
        ]),
    };
    assert_eq!(decided(&benign_dup, &selected, &required), Outcome::Passed);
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

#[test]
fn many_in_scope_repositories_fit_export_size_and_keep_failures_first() {
    let cfg = all_enabled_config(1, "Org baseline");
    let mut selected = Vec::with_capacity(3000);
    let mut attachments = Vec::with_capacity(3000);
    for id in 1..=3000u64 {
        let name = format!("northwind/service-{id:04}");
        selected.push(repo(id, &name));
        let status = match id {
            2999 => "failed",
            3000 => "attaching",
            _ => "attached",
        };
        attachments.push(attachment(id, &name, 1, status));
    }
    let facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", cfg.clone())]),
        configurations: Ok(vec![cfg]),
        attachments: Ok(attachments),
    };
    let result = judged(&facts, &selected, &settings(Some(&["secret_scanning"])));
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert_eq!(replayed(&result), Outcome::Failed);

    // Failures and transitional repos are sorted first so truncation never drops them.
    assert!(
        result
            .observations()
            .iter()
            .any(|obs| obs.key == "repository-2999" && obs.detail.contains("failed"))
    );
    assert!(
        result
            .observations()
            .iter()
            .any(|obs| obs.key == "repository-3000" && obs.detail.contains("attaching"))
    );
    let named = result
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("repository-"))
        .count();
    assert!(named > 0 && named < 3000, "{named}");
    assert!(
        result
            .observations()
            .iter()
            .any(|obs| obs.key == "repositories-not-listed"
                && obs.detail.starts_with(&(3000 - named).to_string()))
    );
}

#[test]
fn many_applied_configurations_fit_export_size_and_replay_accurately() {
    let default_cfg_1 = all_enabled_config(1, "Org baseline");
    let required = settings(Some(&["secret_scanning", "dependabot_alerts"]));

    // 400 distinct applied configurations: 399 strong + 1 weak (ID 400). Even though the full
    // configuration table exceeds portable::MAX_BYTES, the export fits, lists the failing repo
    // naming its configuration and disabled feature, and replays deterministically to Failed.
    let mut configs = vec![default_cfg_1.clone()];
    let mut selected = Vec::with_capacity(400);
    let mut attachments = Vec::with_capacity(400);
    for id in 2..=400u64 {
        let name = format!("northwind/service-{id:04}");
        selected.push(repo(id, &name));
        let cfg = if id == 400 {
            config(
                id,
                "Custom weak configuration 400",
                [
                    Some("disabled"),
                    Some("enabled"),
                    Some("enabled"),
                    Some("enabled"),
                    Some("enabled"),
                ],
            )
        } else {
            all_enabled_config(id, &format!("Custom strong configuration {id:04}"))
        };
        configs.push(cfg);
        attachments.push(attachment(id, &name, id, "attached"));
    }
    selected.push(repo(1, "northwind/service-0001"));
    attachments.push(attachment(1, "northwind/service-0001", 1, "attached"));

    let mixed_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", default_cfg_1.clone())]),
        configurations: Ok(configs),
        attachments: Ok(attachments),
    };
    let result = judged(&mixed_facts, &selected, &required);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert_eq!(replayed(&result), Outcome::Failed);
    let failing_obs = result
        .observations()
        .iter()
        .find(|obs| obs.key == "repository-400")
        .expect("failing repository under weak config must not be starved");
    for token in [
        "northwind/service-0400",
        "Custom weak configuration 400",
        "ID 400",
        "secret_scanning=disabled",
    ] {
        assert!(
            failing_obs.detail.contains(token),
            "{token}: {}",
            failing_obs.detail
        );
    }

    // 400 distinct weak configurations (all 400 failing): failing repository observations are
    // still listed (never starved to zero), overflow configs compact into `omittedApplied`, and
    // replay reproduces Failed within portable::MAX_BYTES.
    let mut all_weak_configs = vec![default_cfg_1.clone()];
    let mut all_weak_selected = Vec::with_capacity(400);
    let mut all_weak_attachments = Vec::with_capacity(400);
    for id in 1001..=1400u64 {
        let name = format!("northwind/legacy-{id:04}");
        all_weak_selected.push(repo(id, &name));
        all_weak_configs.push(config(
            id,
            &format!("Weak custom configuration {id:04}"),
            [
                Some("enabled"),
                Some("enabled"),
                Some("enabled"),
                Some("not_set"),
                Some("enabled"),
            ],
        ));
        all_weak_attachments.push(attachment(id, &name, id, "attached"));
    }
    let all_weak_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", default_cfg_1.clone())]),
        configurations: Ok(all_weak_configs),
        attachments: Ok(all_weak_attachments),
    };
    let all_weak_result = judged(&all_weak_facts, &all_weak_selected, &required);
    assert_eq!(all_weak_result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &all_weak_result));
    assert_eq!(replayed(&all_weak_result), Outcome::Failed);
    let listed_failing = all_weak_result
        .observations()
        .iter()
        .filter(|obs| {
            obs.key.starts_with("repository-") && obs.detail.contains("dependabot_alerts=not_set")
        })
        .count();
    assert!(
        listed_failing > 0,
        "failing repo observations must remain listed"
    );
    let exported = portable::export(WORKSPACE, &all_weak_result).unwrap();
    assert!(exported.record["judged"]["omittedApplied"].is_object());

    // 400 distinct strong configurations (all 400 passing): export compacts overflow configs
    // into `omittedApplied`, fits within portable::MAX_BYTES, and replays to Passed.
    let mut all_strong_configs = vec![default_cfg_1.clone()];
    let mut all_strong_selected = Vec::with_capacity(400);
    let mut all_strong_attachments = Vec::with_capacity(400);
    for id in 2001..=2400u64 {
        let name = format!("northwind/compliant-{id:04}");
        all_strong_selected.push(repo(id, &name));
        all_strong_configs.push(all_enabled_config(
            id,
            &format!("Strong custom configuration {id:04}"),
        ));
        all_strong_attachments.push(attachment(id, &name, id, "attached"));
    }
    let all_strong_facts = CodeSecurityFacts {
        defaults: Ok(vec![default_cfg("all", default_cfg_1)]),
        configurations: Ok(all_strong_configs),
        attachments: Ok(all_strong_attachments),
    };
    let all_strong_result = judged(&all_strong_facts, &all_strong_selected, &required);
    assert_eq!(all_strong_result.outcome(), Outcome::Passed);
    assert!(portable::fits(WORKSPACE, &all_strong_result));
    assert_eq!(replayed(&all_strong_result), Outcome::Passed);
    let exported = portable::export(WORKSPACE, &all_strong_result).unwrap();
    assert!(exported.record["judged"]["omittedApplied"].is_object());
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn collect_reads_defaults_configurations_and_paged_repository_attachments() {
    let source = Synthetic::new(&EVERY);
    let cfg_1 = config_json(
        1,
        "Org default",
        Some("organization"),
        Some("enforced"),
        ["enabled"; 5],
    );
    let cfg_2 = config_json(
        2,
        "Legacy custom",
        Some("organization"),
        Some("unenforced"),
        ["enabled", "disabled", "not_set", "enabled", "not_set"],
    );
    let cfg_3 = config_json(
        3,
        "Secondary strict",
        Some("organization"),
        Some("enforced"),
        ["enabled"; 5],
    );
    source.with(|github| {
        github.code_security_defaults = vec![json!({
            "default_for_new_repos": "all",
            "configuration": cfg_1
        })];
        // Three configurations spans two cursor pages (2 per page in Synthetic).
        github.code_security_configurations = vec![cfg_1, cfg_2, cfg_3];
        // Three repos under config 1 spans two cursor pages (2 per page in Synthetic).
        github.code_security_repositories.insert(
            1,
            vec![
                attachment_json(101, "northwind/payments-api", "attached"),
                attachment_json(102, "northwind/ledger", "enforced"),
                attachment_json(103, "northwind/core", "enterprise_enforced"),
            ],
        );
        github.code_security_repositories.insert(
            2,
            vec![attachment_json(101, "northwind/payments-api", "removed")],
        );
    });

    let (transport, credentials, server) = serve(&source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let facts =
        collect::code_security_configurations(&transport, &credentials, &installation, UNLIMITED)
            .await;
    server.abort();

    assert_eq!(facts.defaults.as_ref().unwrap().len(), 1);
    assert_eq!(facts.configurations.as_ref().unwrap().len(), 3);
    assert_eq!(facts.attachments.as_ref().unwrap().len(), 4);
    source.with(|github| {
        assert!(
            github
                .requests
                .iter()
                .any(|path| path.contains("/code-security/configurations?after=c2")),
            "{:?}",
            github.requests
        );
        assert!(
            github.requests.iter().any(|path| {
                path.contains("/code-security/configurations/1/repositories?status=all&after=c2")
            }),
            "{:?}",
            github.requests
        );
    });

    let selected = vec![
        repo(101, "northwind/payments-api"),
        repo(102, "northwind/ledger"),
        repo(103, "northwind/core"),
    ];
    let required = settings(Some(&[
        "secret_scanning",
        "secret_scanning_push_protection",
        "dependabot_alerts",
    ]));
    assert_eq!(decided(&facts, &selected, &required), Outcome::Passed);
}

#[tokio::test]
#[ignore = "requires openssl"]
async fn collect_skips_reads_without_organization_administration_and_classifies_http_errors() {
    let required = settings(Some(&["secret_scanning"]));
    let selected = vec![repo(101, "northwind/payments-api")];

    // Missing organization_administration permission: zero calls, gap names permission.
    let without_perm = Synthetic::new(&["metadata", "members"]);
    let (transport, credentials, server) = serve(&without_perm).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let facts =
        collect::code_security_configurations(&transport, &credentials, &installation, UNLIMITED)
            .await;
    server.abort();
    assert_eq!(
        facts.defaults,
        Err(Gap::missing(ORGANIZATION_ADMINISTRATION))
    );
    without_perm.with(|github| {
        assert!(
            !github
                .requests
                .iter()
                .any(|path| path.contains("/code-security/")),
            "{:?}",
            github.requests
        );
    });
    let result = judged(&facts, &selected, &required);
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(result.observations().iter().any(|obs| {
        obs.key
            == format!(
                "{}{ORGANIZATION_ADMINISTRATION}",
                run::MISSING_PERMISSION_KEY
            )
            && obs.detail == ORGANIZATION_ADMINISTRATION
    }));

    // 403 Forbidden -> MissingPermission (not manifest missing permission);
    // 401 Unauthorized -> SourceUnavailable (distinct from MissingPermission).
    for (status, expected_reason) in [
        (StatusCode::FORBIDDEN, CoverageReason::MissingPermission),
        (StatusCode::UNAUTHORIZED, CoverageReason::SourceUnavailable),
        (StatusCode::TOO_MANY_REQUESTS, CoverageReason::RateLimit),
    ] {
        let source = Synthetic::new(&EVERY);
        source.with(|github| {
            github.refused.insert(
                "/orgs/northwind/code-security/configurations/defaults?page=1".to_owned(),
                status,
            );
        });
        let (transport, credentials, server) = serve(&source).await;
        let installation = transport.installation(&credentials).await.unwrap();
        let facts = collect::code_security_configurations(
            &transport,
            &credentials,
            &installation,
            UNLIMITED,
        )
        .await;
        server.abort();
        let result = judged(&facts, &selected, &required);
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{status}");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence, "{status}");
        assert_eq!(
            result.collection().coverage.reasons(),
            &[expected_reason],
            "{status}"
        );
        assert!(
            !result
                .observations()
                .iter()
                .any(|obs| obs.key.starts_with(run::MISSING_PERMISSION_KEY)),
            "{status}"
        );
    }

    // Incomplete paging: page 2 of repository attachments fails -> InsufficientEvidence.
    let paging_source = Synthetic::new(&EVERY);
    let cfg_1 = config_json(
        1,
        "Org default",
        Some("organization"),
        Some("enforced"),
        ["enabled"; 5],
    );
    paging_source.with(|github| {
        github.code_security_defaults = vec![json!({
            "default_for_new_repos": "all",
            "configuration": cfg_1
        })];
        github.code_security_configurations = vec![cfg_1];
        github.code_security_repositories.insert(
            1,
            vec![
                attachment_json(101, "northwind/payments-api", "attached"),
                attachment_json(102, "northwind/ledger", "attached"),
                attachment_json(103, "northwind/core", "attached"),
            ],
        );
        github.refused.insert(
            "/orgs/northwind/code-security/configurations/1/repositories?status=all&after=c2"
                .to_owned(),
            StatusCode::INTERNAL_SERVER_ERROR,
        );
    });
    let (transport, credentials, server) = serve(&paging_source).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let facts =
        collect::code_security_configurations(&transport, &credentials, &installation, UNLIMITED)
            .await;
    server.abort();
    assert!(facts.attachments.is_err());
    assert_eq!(
        decided(&facts, &selected, &required),
        Outcome::InsufficientEvidence
    );

    // Stalled endpoint times out cleanly within STALL_READ_LIMIT.
    let stalled = Synthetic::new(&EVERY);
    stalled.with(|github| {
        github.stalled.insert("code-security-defaults");
    });
    let (transport, credentials, server) = serve(&stalled).await;
    let installation = transport.installation(&credentials).await.unwrap();
    let facts = guarded(collect::code_security_configurations(
        &transport,
        &credentials,
        &installation,
        STALL_READ_LIMIT,
    ))
    .await;
    server.abort();
    assert!(
        stalled.with(|github| github.stalled_hits.contains("code-security-defaults")),
        "code-security-defaults endpoint was never reached before STALL_READ_LIMIT expired"
    );
    assert_eq!(
        decided(&facts, &selected, &required),
        Outcome::InsufficientEvidence
    );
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
