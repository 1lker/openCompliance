//! Comprehensive unit and fake-HTTP tests for the Heroku read-only connector.

use std::{
    collections::BTreeSet,
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{DateTime, Datelike, Duration as ChronoDuration, NaiveDate, Utc};
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TokenSeal,
    client::{
        AccessToken, Addon, App, AppFeature, AuditArchive, Collaborator, Heroku, InboundRule,
        InboundRuleset, SourceError, SshKey, TeamInvitation, TeamMember, TeamPreferences,
        parse_pem_certificate_validity, redact_drain_url, redact_endpoint_url,
    },
    collect_with_token, infer_plan,
    rules::{
        ADMIN_COUNT_BOUNDED, ADMINS_MFA_OR_SSO, ALL_MEMBERS_MFA_OR_SSO,
        APP_COLLABORATORS_AUTHORIZED, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
        APPS_SUPPORTED_STACK, CATALOG, COLLECTOR_VERSION, CONNECTOR_NO_STALE_SSH_KEYS,
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED, CUSTOM_DOMAINS_TLS_ACTIVE,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED, ENTERPRISE_AUDIT_TRAIL_ACTIVE,
        ENTERPRISE_EMAIL_DOMAINS_RESTRICTED, INTERNAL_APPS_USE_INTERNAL_ROUTING, Inputs,
        KVS_PERSISTENCE_AND_HA_TIER, LEAVERS_REMOVED, MEMBERS_SSO_FEDERATED,
        POSTGRES_HIGH_AVAILABILITY_TIER, POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
        PRIVATE_SPACE_DATA_ADDONS_ISOLATED, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED,
        PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN, PRODUCTION_APPS_IN_PRIVATE_SPACE, Parameters, RULES,
        Receipt, SCOPE_PURPOSES, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING, SOURCE, SSO_CONFIGURED,
        STALE_TEAM_INVITATIONS, TEAM_ADDON_CONTROLS_ENFORCED, TEAM_APPS_LOCKED,
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE, V1_RULES, evaluate_all,
    },
    store::Plan,
    test_support::{
        DRAIN_SECRET, FakeHeroku, OAUTH_LIST_SECRET, Page, TELEMETRY_HEADER_SECRET, TOKEN,
        northwind_hr_roster, northwind_parameters, northwind_passing_inputs,
        personal_account_inputs, sample_pem_certificate, write_token_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, CoverageReason, CoverageState,
        LiveProbeOutcome, Observation, Outcome, Provider, Target, health::HealthState, portable,
    },
    connector_inventory::SecretReference,
    hr_roster::{Person, Roster, Status},
    server_secret::EncryptionSecret,
};

fn find_rule<'a>(results: &'a [CheckResult], rule_id: &str) -> &'a CheckResult {
    results
        .iter()
        .find(|result| result.collection().rule.id == rule_id)
        .unwrap_or_else(|| panic!("missing result for {rule_id}"))
}

fn assert_portable_replay(results: &[CheckResult]) {
    for result in results {
        let bundle = portable::export("northwind", result).expect("export check bundle");
        let verified = bundle.replay(RULES.iter().copied()).unwrap_or_else(|err| {
            panic!(
                "portable replay failed for {}: {err}",
                result.collection().rule.id
            )
        });
        assert_eq!(verified.outcome, result.outcome());
        assert_eq!(verified.check_id, bundle.check_id);
    }
}

fn eval_one(inputs: &Inputs, rule_id: &str) -> CheckResult {
    let results = evaluate_all(inputs, inputs.observed_at, inputs.observed_at);
    assert_portable_replay(&results);
    find_rule(&results, rule_id).clone()
}

// ============================================================================
// 1. Catalog, RuleIdentity, Scope, Config & TokenSeal invariants
// ============================================================================

#[test]
fn catalog_and_rules_ship_exact_28_readonly_rules() {
    assert_eq!(RULES.len(), 28);
    assert_eq!(CATALOG.len(), 28);
    assert_eq!(V1_RULES.len(), 5);

    let v2_ids: BTreeSet<&str> = [
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id,
        PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id,
        PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id,
        POSTGRES_HIGH_AVAILABILITY_TIER.id,
        APPS_SUPPORTED_STACK.id,
    ]
    .into_iter()
    .collect();
    assert_eq!(v2_ids.len(), 5);

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for (rule, entry) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(entry.rule, *rule);
        assert_eq!(rule.provider, Provider::Heroku);
        assert!(rule.record_addressed);
        assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
        assert!(
            prefixes.insert(rule.check_prefix),
            "duplicate check_prefix {}",
            rule.check_prefix
        );
        assert!(!entry.resource_scope.is_empty());
        assert!(!entry.how_to_fix.is_empty());
        if v2_ids.contains(rule.id) {
            assert_eq!(rule.version, format!("{}@2", rule.id));
            assert_eq!(entry.versions.len(), 2);
            assert_eq!(entry.versions[0].version, format!("{}@2", rule.id));
            assert_eq!(entry.versions[1].version, format!("{}@1", rule.id));
        } else {
            assert_eq!(rule.version, format!("{}@1", rule.id));
            assert_eq!(entry.versions.len(), 1);
            assert_eq!(entry.versions[0].version, rule.version);
        }
        for &perm in rule.permissions {
            assert!(
                matches!(perm, "identity" | "read"),
                "non-readonly scope {perm} on {}",
                rule.id
            );
        }
    }

    // Historical `@1` rules match the exact 5 bumped IDs and replay offline via `RULES + V1_RULES`.
    let v1_ids: BTreeSet<&str> = V1_RULES.iter().map(|rule| rule.id).collect();
    assert_eq!(v1_ids, v2_ids);
    let now = Utc::now();
    for v1_rule in V1_RULES {
        assert_eq!(v1_rule.version, format!("{}@1", v1_rule.id));
        assert_eq!(v1_rule.provider, Provider::Heroku);
        assert!(v1_rule.record_addressed);
        let active = RULES
            .iter()
            .find(|r| r.id == v1_rule.id)
            .expect("active rule for V1_RULES entry");
        assert_eq!(v1_rule.check_prefix, active.check_prefix);
        assert_eq!(v1_rule.permissions, active.permissions);

        let v1_result = CheckResult::new(
            Collection {
                rule: *v1_rule,
                target: Target {
                    id: "acc-northwind-1".to_owned(),
                    name: "Northwind".to_owned(),
                },
                run: CollectionRun {
                    requested_scope: vec!["heroku".to_owned()],
                    window_from: None,
                    as_of: now,
                    collector_version: COLLECTOR_VERSION,
                    started_at: now,
                    finished_at: now,
                },
                coverage: Coverage::complete(),
            },
            Outcome::Passed,
            vec![Observation {
                key: "summary".to_owned(),
                label: "Historical v1 check".to_owned(),
                detail: "Synthetic v1 record for offline replay check.".to_owned(),
                source: SOURCE.to_owned(),
                observed_at: now,
            }],
            "Historical v1 record".to_owned(),
        );
        let bundle = portable::export("northwind", &v1_result).expect("export v1 bundle");
        assert!(
            bundle.replay(RULES.iter().copied()).is_err(),
            "v1 bundle for {} must not replay without V1_RULES",
            v1_rule.id
        );
        let verified = bundle
            .replay(RULES.iter().copied().chain(V1_RULES.iter().copied()))
            .unwrap_or_else(|err| panic!("v1 replay failed for {}: {err}", v1_rule.id));
        assert_eq!(verified.check_id, bundle.check_id);
        assert_eq!(verified.outcome, Outcome::Passed);
        assert_eq!(
            serde_json::to_value(&verified).unwrap()["ruleVersion"],
            v1_rule.version
        );
    }

    // Runtime config-var inspection is excluded because it requires `read-protected` secret access.
    assert!(!ids.contains("heroku-config-vars-no-insecure-runtime-flags"));
    // Strictly read-only scopes and split least-privilege RBAC rows listed (F-36).
    for expected_scope in [
        "identity",
        "read",
        "rbac:team-viewer+enterprise-view",
        "rbac:team-member",
        "rbac:app-manage+deploy-or-operate",
        "rbac:team-admin",
        "rbac:enterprise-manage",
    ] {
        assert!(
            SCOPE_PURPOSES
                .iter()
                .any(|(scope, _)| *scope == expected_scope),
            "missing expected scope row {expected_scope}"
        );
    }
    assert!(
        !SCOPE_PURPOSES
            .iter()
            .any(|(scope, _)| *scope == "rbac:team-admin-or-app-manage-deploy-operate")
    );
    assert!(!SCOPE_PURPOSES.iter().any(|(scope, _)| {
        matches!(
            *scope,
            "read-protected" | "global" | "write" | "write-protected"
        )
    }));
}

#[test]
fn config_loading_enforces_private_mode_oidc_encryption_secret_and_token_file() {
    let private_policy = AccessPolicy::new("https://compliance.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    let secret = || Ok(Some(EncryptionSecret::from_bytes(&[9; 32])));
    let no_secret = || Ok(None);

    // Unset returns Ok(None).
    assert!(
        Config::load_with(&private_policy, true, &|_| None, no_secret)
            .unwrap()
            .is_none()
    );

    let dir = tempfile::tempdir().unwrap();
    let valid_path = write_token_file(dir.path(), &format!("{TOKEN}\n"));
    let valid_path_str = valid_path.display().to_string();

    let valid_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };

    // Public demo refused.
    assert!(Config::load_with(&demo_policy, true, &valid_env, secret).is_err());
    // Missing shared OIDC refused.
    assert!(Config::load_with(&private_policy, false, &valid_env, secret).is_err());
    // Missing encryption secret refused.
    assert!(Config::load_with(&private_policy, true, &valid_env, no_secret).is_err());
    // Demo workspace refused.
    let demo_ws = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("demo".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &demo_ws, secret).is_err());

    // Missing token file env var when workspace is set -> refused naming the setting.
    let no_token_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        _ => None,
    };
    let err = Config::load_with(&private_policy, true, &no_token_env, secret).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("OPEN_COMPLIANCE_HEROKU_TOKEN_FILE"),
        "unexpected error: {err}"
    );

    // Token file set without workspace -> refused naming workspace.
    let no_ws_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(valid_path_str.clone()),
        _ => None,
    };
    let err = Config::load_with(&private_policy, true, &no_ws_env, secret).unwrap_err();
    assert!(
        err.to_string()
            .starts_with("OPEN_COMPLIANCE_HEROKU_WORKSPACE"),
        "unexpected error: {err}"
    );

    // Missing path, directory, empty file, NUL byte, malformed token, and non-regular file refused.
    let missing_path = dir.path().join("does-not-exist").display().to_string();
    let dir_path = dir.path().display().to_string();
    let empty_path = dir.path().join("empty-token");
    std::fs::write(&empty_path, "   \r\n").unwrap();
    let nul_path = dir.path().join("nul-token");
    std::fs::write(&nul_path, b"HRKU-abc\0def").unwrap();
    let bad_token_path = dir.path().join("bad-token");
    std::fs::write(&bad_token_path, "has whitespace inside").unwrap();

    let mut bad_paths = vec![
        missing_path,
        dir_path,
        empty_path.display().to_string(),
        nul_path.display().to_string(),
        bad_token_path.display().to_string(),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_path = dir.path().join("token-symlink");
        symlink(&valid_path, &link_path).unwrap();
        bad_paths.push(link_path.display().to_string());
        if std::path::Path::new("/dev/null").exists() {
            bad_paths.push("/dev/null".to_owned());
        }
    }
    for bad in bad_paths {
        let env = |key: &str| match key {
            "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
            "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(bad.clone()),
            _ => None,
        };
        let err = Config::load_with(&private_policy, true, &env, secret).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("OPEN_COMPLIANCE_HEROKU_TOKEN_FILE"),
            "unexpected error for {bad}: {err}"
        );
    }

    // Valid configuration succeeds and exposes file SecretReference.
    let cfg = Config::load_with(&private_policy, true, &valid_env, secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), "northwind");
    assert_eq!(
        cfg.secret_reference(),
        SecretReference::file(valid_path_str)
    );
}

#[test]
fn token_seal_binds_workspace_and_target_aad_and_redacts_debug() {
    let seal = TokenSeal::new(&EncryptionSecret::from_bytes(&[5; 32]));
    let token = AccessToken::parse(TOKEN).unwrap();
    let sealed = seal.seal("northwind", "acc-1", &token).unwrap();
    assert_eq!(
        seal.open("northwind", "acc-1", &sealed),
        Some(token.clone())
    );
    assert_eq!(seal.open("other-ws", "acc-1", &sealed), None);
    assert_eq!(seal.open("northwind", "acc-2", &sealed), None);

    let mut tampered = sealed.clone();
    tampered[0] ^= 0xFF;
    assert_eq!(seal.open("northwind", "acc-1", &tampered), None);

    assert_eq!(format!("{token:?}"), "AccessToken(..)");
    assert_eq!(format!("{seal:?}"), "TokenSeal(..)");
    assert!(!format!("{token:?}").contains(TOKEN));
}

#[test]
fn parameters_normalization_trims_lowercases_sorts_and_dedups() {
    let params = Parameters {
        allowed_email_domains: Some(vec![
            " Northwind.Example ".to_owned(),
            "acme.example".to_owned(),
            "northwind.example".to_owned(),
            "   ".to_owned(),
        ]),
        ..Parameters::default()
    };
    assert_eq!(
        params.normalized().allowed_email_domains,
        Some(vec![
            "acme.example".to_owned(),
            "northwind.example".to_owned()
        ])
    );
}

// ============================================================================
// 2. All 28 rules passing + offline replay (Receipt::replay & Bundle::replay)
// ============================================================================

#[test]
fn all_28_rules_pass_and_replay_offline_deterministically() {
    let now = Utc::now();
    let inputs = northwind_passing_inputs(now);
    let results = evaluate_all(&inputs, now, now);
    assert_eq!(results.len(), 28);
    for result in &results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "expected {} to pass, got {:?} (observations: {:?})",
            result.collection().rule.id,
            result.outcome(),
            result.observations()
        );
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }
    assert_portable_replay(&results);

    let receipt = Receipt::new(inputs);
    assert_eq!(receipt.assessments.len(), 28);
    assert_eq!(receipt.replay(), receipt);
}

// ============================================================================
// 3. Pass / Fail / InsufficientEvidence tests for EVERY SINGLE ONE of the 28 rules
// ============================================================================

#[test]
fn rule_01_and_02_mfa_or_sso_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: non-federated admin with two_factor_authentication: false
    let mut fail_admin = northwind_passing_inputs(now);
    fail_admin.team_members.get_mut("team-nw-1").unwrap()[0].federated = Some(false);
    fail_admin.team_members.get_mut("team-nw-1").unwrap()[0].identity_provider = None;
    fail_admin.team_members.get_mut("team-nw-1").unwrap()[0].two_factor_authentication =
        Some(false);
    assert_eq!(
        eval_one(&fail_admin, ADMINS_MFA_OR_SSO.id).outcome(),
        Outcome::Failed
    );
    assert_eq!(
        eval_one(&fail_admin, ALL_MEMBERS_MFA_OR_SSO.id).outcome(),
        Outcome::Failed
    );

    // Non-admin fails Rule 2 but passes Rule 1.
    let mut fail_viewer = northwind_passing_inputs(now);
    fail_viewer.team_members.get_mut("team-nw-1").unwrap()[1].two_factor_authentication =
        Some(false);
    assert_eq!(
        eval_one(&fail_viewer, ADMINS_MFA_OR_SSO.id).outcome(),
        Outcome::Passed
    );
    assert_eq!(
        eval_one(&fail_viewer, ALL_MEMBERS_MFA_OR_SSO.id).outcome(),
        Outcome::Failed
    );

    // Plan gate: personal account -> OutOfLicence / InsufficientEvidence (NEVER Failed!)
    let personal = personal_account_inputs(now);
    for rule_id in [ADMINS_MFA_OR_SSO.id, ALL_MEMBERS_MFA_OR_SSO.id] {
        let res = eval_one(&personal, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
    }

    // Non-Enterprise Team omitting two_factor_authentication -> OutOfLicence / InsufficientEvidence
    let mut mfa_omitted = northwind_passing_inputs(now);
    mfa_omitted.team_members.get_mut("team-nw-1").unwrap()[0].federated = Some(false);
    mfa_omitted.team_members.get_mut("team-nw-1").unwrap()[0].identity_provider = None;
    mfa_omitted.team_members.get_mut("team-nw-1").unwrap()[0].two_factor_authentication = None;
    for rule_id in [ADMINS_MFA_OR_SSO.id, ALL_MEMBERS_MFA_OR_SSO.id] {
        let res = eval_one(&mfa_omitted, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
    }

    // Pagination gap -> PaginationGap / InsufficientEvidence
    let mut gap = northwind_passing_inputs(now);
    gap.team_members_errors
        .insert("team-nw-1".to_owned(), SourceError::PaginationGap);
    let res = eval_one(&gap, ADMINS_MFA_OR_SSO.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::PaginationGap)
    );
}

#[test]
fn rule_03_leavers_removed_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: terminated leaver still on Team member roster past grace window.
    let mut fail = northwind_passing_inputs(now);
    fail.team_members
        .get_mut("team-nw-1")
        .unwrap()
        .push(TeamMember {
            id: "tm-cleo".to_owned(),
            user_id: Some("usr-cleo".to_owned()),
            email: "cleo@northwind.example".to_owned(),
            member_role: Some("member".to_owned()),
            two_factor_authentication: Some(true),
            federated: Some(true),
            identity_provider: None,
        });
    assert_eq!(
        eval_one(&fail, LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed
    );

    // Fail: terminated leaver still has pending Team invitation past grace window.
    let mut fail_inv = northwind_passing_inputs(now);
    fail_inv
        .team_invitations
        .get_mut("team-nw-1")
        .unwrap()
        .push(TeamInvitation {
            id: "inv-cleo".to_owned(),
            user_email: "cleo@northwind.example".to_owned(),
            invited_role: Some("viewer".to_owned()),
            invited_by_email: Some("ana@northwind.example".to_owned()),
            created_at: now - ChronoDuration::days(3),
            updated_at: None,
        });
    assert_eq!(
        eval_one(&fail_inv, LEAVERS_REMOVED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: missing HR roster
    let mut no_roster = northwind_passing_inputs(now);
    no_roster.hr_roster = None;
    let res = eval_one(&no_roster, LEAVERS_REMOVED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("HR"))
    );

    // Insufficient: incomplete HR roster
    let mut partial_roster = northwind_passing_inputs(now);
    partial_roster.hr_roster = Some(Roster {
        as_of: now,
        complete: false,
        people: vec![Person {
            id: "wkr-1".to_owned(),
            status: Status::Leaver,
            source_status: "TERMINATED".to_owned(),
            start_date: None,
            end_date: NaiveDate::from_ymd_opt(2026, 1, 1),
            work_email: Some("cleo@northwind.example".to_owned()),
            manager_id: None,
            department: None,
            title: None,
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }],
        sources: Vec::new(),
        conflicts: Vec::new(),
    });
    assert_eq!(
        eval_one(&partial_roster, LEAVERS_REMOVED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Insufficient: leaver_grace_days unset
    let mut no_grace = northwind_passing_inputs(now);
    no_grace.parameters.leaver_grace_days = None;
    let res = eval_one(&no_grace, LEAVERS_REMOVED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(res.blocking_settings(), ["Leaver grace window"]);
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("leaverGraceDays"))
    );
}

#[test]
fn rule_03_leavers_removed_supports_multi_hr_provenance_conflicts_and_all_conflicting_roster() {
    let now = Utc::now();
    let past = now.date_naive() - ChronoDuration::days(10);
    let mk_person = |id: &str, status: Status, end: Option<NaiveDate>, email: &str| Person {
        id: id.to_owned(),
        status,
        source_status: format!("{status:?}"),
        start_date: None,
        end_date: end,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: None,
        title: None,
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
    };
    let eval_with = |latest: crate::hr_roster::Latest| {
        let mut inputs = northwind_passing_inputs(now);
        let (recorded, conflicts) = latest.into_parts();
        if let Some(rec) = recorded {
            inputs.hr_roster_provider = Some(rec.provider);
            inputs.hr_roster = Some(rec.roster);
        } else {
            inputs.hr_roster_provider = None;
            inputs.hr_roster = None;
        }
        inputs.hr_roster_conflicts = conflicts;
        let receipt = Receipt::new(inputs);
        let round_trip: Receipt =
            serde_json::from_value(serde_json::to_value(&receipt).unwrap()).unwrap();
        let replayed = evaluate_all(&round_trip.inputs, now, now);
        assert_portable_replay(&replayed);
        find_rule(&replayed, LEAVERS_REMOVED.id).clone()
    };

    // 1. Two active HR sources (BambooHR + Deel): per-person provenance + active-overrides-leaver -> Pass
    let composed = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", Status::Active, None, "ana@northwind.example"),
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("d-ana", Status::Leaver, Some(past), "ana@northwind.example"),
                    mk_person(
                        "d-gone",
                        Status::Leaver,
                        Some(past),
                        "d-gone@northwind.example",
                    ),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let pass = eval_with(composed);
    assert_eq!(pass.outcome(), Outcome::Passed);
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.key == "summary" && o.detail.contains("BambooHR and Deel"))
    );
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.detail.contains("b-gone@northwind.example") && o.source.contains("BambooHR"))
    );
    assert!(
        pass.observations()
            .iter()
            .any(|o| o.detail.contains("d-gone@northwind.example") && o.source.contains("Deel"))
    );

    // 2. Conflicting person emits hr-roster-conflict-0, prevents false Pass -> InsufficientEvidence,
    //    and preserves Failed when a non-conflicting leaver still has Heroku access.
    let conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person(
                        "b-gone",
                        Status::Leaver,
                        Some(past),
                        "b-gone@northwind.example",
                    ),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let conf = eval_with(conflicted);
    assert_eq!(conf.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conf.observations().iter().any(
            |o| o.key == "hr-roster-conflict-0" && o.detail.contains("carol@northwind.example")
        )
    );

    let conflicted_fail = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![
                    mk_person("b-ana", Status::Leaver, Some(past), "ana@northwind.example"),
                    mk_person("b-carol", Status::Active, None, "carol@northwind.example"),
                ],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    assert_eq!(eval_with(conflicted_fail).outcome(), Outcome::Failed);

    // 3. All-conflicting roster (people.is_empty() && !conflicts.is_empty()) -> InsufficientEvidence
    //    with hr-roster-conflict-0 (not NotApplicable).
    let all_conflicted = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-carol",
                    Status::Active,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "d-carol",
                    Status::NotStarted,
                    None,
                    "carol@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let all_conf = eval_with(all_conflicted);
    assert_eq!(all_conf.outcome(), Outcome::InsufficientEvidence);
    assert!(
        all_conf
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );

    // 4. Incomplete source in multi-HR composition names the incomplete HR system.
    let partial = crate::hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: now,
                complete: true,
                people: vec![mk_person(
                    "b-ana",
                    Status::Active,
                    None,
                    "ana@northwind.example",
                )],
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            false,
            Roster {
                as_of: now,
                complete: false,
                people: Vec::new(),
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    let partial_res = eval_with(partial);
    assert_eq!(partial_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        partial_res
            .observations()
            .iter()
            .any(|o| o.key == "evidence-gap-hr-roster"
                && o.detail.contains("BambooHR and Deel")
                && o.detail.contains("Deel"))
    );
}

#[test]
fn rule_04_admin_count_bounded_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: exceeds max_team_admins (set max=0 with 1 admin)
    let mut fail = northwind_passing_inputs(now);
    fail.parameters.min_team_admins = Some(0);
    fail.parameters.max_team_admins = Some(0);
    assert_eq!(
        eval_one(&fail, ADMIN_COUNT_BOUNDED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: unset bounds
    let mut unset = northwind_passing_inputs(now);
    unset.parameters.max_team_admins = None;
    let unset_res = eval_one(&unset, ADMIN_COUNT_BOUNDED.id);
    assert_eq!(unset_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset_res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(unset_res.blocking_settings(), ["Maximum team admins"]);

    // Insufficient: inverted team and enterprise bounds record clean setting labels, not prose.
    let mut inverted = northwind_passing_inputs(now);
    inverted.parameters.min_team_admins = Some(5);
    inverted.parameters.max_team_admins = Some(2);
    inverted.parameters.min_enterprise_managers = Some(4);
    inverted.parameters.max_enterprise_managers = Some(1);
    let inv_res = eval_one(&inverted, ADMIN_COUNT_BOUNDED.id);
    assert_eq!(inv_res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        inv_res.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        inv_res.blocking_settings(),
        [
            "Minimum team admins",
            "Maximum team admins",
            "Minimum enterprise managers",
            "Maximum enterprise managers",
        ]
    );

    // Insufficient: personal account plan gate
    let personal = personal_account_inputs(now);
    let res = eval_one(&personal, ADMIN_COUNT_BOUNDED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[test]
fn rule_05_team_default_role_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: default-permission = admin
    let mut fail = northwind_passing_inputs(now);
    fail.team_preferences.insert(
        "team-nw-1".to_owned(),
        TeamPreferences {
            default_permission: Some("admin".to_owned()),
            addons_controls: Some(true),
        },
    );
    assert_eq!(
        eval_one(&fail, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: personal account (OutOfLicence)
    let res = eval_one(
        &personal_account_inputs(now),
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Insufficient: 403 PermissionDenied
    let mut perm = northwind_passing_inputs(now);
    perm.team_preferences.clear();
    perm.team_preferences_errors
        .insert("team-nw-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[test]
fn rule_06_app_collaborators_authorized_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: external collaborator not in approved list or allowed domains
    let mut fail = northwind_passing_inputs(now);
    fail.parameters.approved_collaborator_emails = Some(vec![]);
    fail.parameters.allowed_collaborator_domains = None;
    assert_eq!(
        eval_one(&fail, APP_COLLABORATORS_AUTHORIZED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: neither parameter set
    let mut unset = northwind_passing_inputs(now);
    unset.parameters.approved_collaborator_emails = None;
    unset.parameters.allowed_collaborator_domains = None;
    assert_eq!(
        eval_one(&unset, APP_COLLABORATORS_AUTHORIZED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Insufficient: 403 PermissionDenied on collaborators
    let mut perm = northwind_passing_inputs(now);
    perm.app_collaborators_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[test]
fn rule_07_sso_configured_fail_cert_expiry_and_insufficient_cases() {
    let now = Utc::now();

    // Verify PEM X.509 parser directly on valid and expired certificates.
    let valid_pem = sample_pem_certificate("250101000000Z", "301231235959Z");
    let (start, end) = parse_pem_certificate_validity(&valid_pem).unwrap();
    assert!(start < now && end > now);
    let expired_pem = sample_pem_certificate("200101000000Z", "220101000000Z");
    let (_, exp_end) = parse_pem_certificate_validity(&expired_pem).unwrap();
    assert!(exp_end < now);

    // Fail: team without identity_provider and no covering enterprise IdP
    let mut no_idp = northwind_passing_inputs(now);
    no_idp.enterprise_accounts[0].identity_provider = None;
    no_idp.teams[0].identity_provider = None;
    assert_eq!(
        eval_one(&no_idp, SSO_CONFIGURED.id).outcome(),
        Outcome::Failed
    );

    // Fail: expired SAML signing certificate
    let mut expired = northwind_passing_inputs(now);
    expired
        .team_identity_providers
        .get_mut("team-nw-1")
        .unwrap()[0]
        .certificate_not_after = Some(now - ChronoDuration::days(1));
    assert_eq!(
        eval_one(&expired, SSO_CONFIGURED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: personal account plan gate
    let res = eval_one(&personal_account_inputs(now), SSO_CONFIGURED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Insufficient: Team viewer receives 403 on GET /teams/{team}/identity-providers
    let mut viewer_403 = northwind_passing_inputs(now);
    viewer_403.team_identity_providers.clear();
    viewer_403
        .team_identity_providers_errors
        .insert("team-nw-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&viewer_403, SSO_CONFIGURED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("Team member or admin"))
    );
}

#[test]
fn rule_08_members_sso_federated_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: non-exempt member not federated
    let mut fail = northwind_passing_inputs(now);
    fail.parameters.approved_non_federated_accounts = Some(vec![]);
    assert_eq!(
        eval_one(&fail, MEMBERS_SSO_FEDERATED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: SSO not enabled on any team or enterprise account
    let mut no_sso = northwind_passing_inputs(now);
    no_sso.enterprise_accounts[0].identity_provider = None;
    no_sso.teams[0].identity_provider = None;
    let res = eval_one(&no_sso, MEMBERS_SSO_FEDERATED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[test]
fn rule_09_and_10_enterprise_audit_trail_fail_plan_and_permission_cases() {
    let now = Utc::now();

    // Rule 9 Fail: empty archives on old Enterprise Account with manage permission
    let mut fail9 = northwind_passing_inputs(now);
    fail9
        .enterprise_archives
        .insert("ent-nw-1".to_owned(), vec![]);
    assert_eq!(
        eval_one(&fail9, ENTERPRISE_AUDIT_TRAIL_ACTIVE.id).outcome(),
        Outcome::Failed
    );

    // Rule 10 Fail: missing one calendar month in 3-month retention window
    let mut fail10 = northwind_passing_inputs(now);
    fail10
        .enterprise_archives
        .get_mut("ent-nw-1")
        .unwrap()
        .pop();
    assert_eq!(
        eval_one(&fail10, ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id).outcome(),
        Outcome::Failed
    );

    // Rule 9 & 10 Plan gate: non-Enterprise -> OutOfLicence / InsufficientEvidence (NEVER Failed!)
    let mut non_ent = northwind_passing_inputs(now);
    non_ent.enterprise_accounts.clear();
    for rule_id in [
        ENTERPRISE_AUDIT_TRAIL_ACTIVE.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
    ] {
        let res = eval_one(&non_ent, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence)
        );
    }

    // Rule 9 & 10 Missing Enterprise manage permission (view-only role or 403) -> MissingPermission
    let mut view_only = northwind_passing_inputs(now);
    view_only.enterprise_accounts[0].permissions = vec!["view".to_owned()];
    for rule_id in [
        ENTERPRISE_AUDIT_TRAIL_ACTIVE.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
    ] {
        let res = eval_one(&view_only, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
        assert!(
            res.observations()
                .iter()
                .any(|obs| obs.detail.contains("Enterprise Account manage"))
        );
    }

    // Rule 10 unset minArchiveMonths -> InsufficientEvidence
    let mut unset10 = northwind_passing_inputs(now);
    unset10.parameters.min_archive_months = None;
    assert_eq!(
        eval_one(&unset10, ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn rule_11_enterprise_email_domains_fail_and_insufficient_cases() {
    let now = Utc::now();

    // Fail: empty required_email_domains
    let mut fail = northwind_passing_inputs(now);
    fail.enterprise_accounts[0].required_email_domains.clear();
    assert_eq!(
        eval_one(&fail, ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id).outcome(),
        Outcome::Failed
    );

    // Fail: external member email outside allowedEmailDomains
    let mut fail_member = northwind_passing_inputs(now);
    fail_member.team_members.get_mut("team-nw-1").unwrap()[1].email =
        "outsider@other.example".to_owned();
    assert_eq!(
        eval_one(&fail_member, ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id).outcome(),
        Outcome::Failed
    );

    // Insufficient: non-Enterprise plan gate
    let mut non_ent = northwind_passing_inputs(now);
    non_ent.enterprise_accounts.clear();
    let res = eval_one(&non_ent, ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Insufficient: allowedEmailDomains unset
    let mut unset = northwind_passing_inputs(now);
    unset.parameters.allowed_email_domains = None;
    assert_eq!(
        eval_one(&unset, ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn rule_12_and_13_team_apps_locked_and_stale_invitations() {
    let now = Utc::now();

    // Rule 12 Fail: unlocked production team app
    let mut unlocked = northwind_passing_inputs(now);
    unlocked.team_apps.get_mut("team-nw-1").unwrap()[0].locked = Some(false);
    assert_eq!(
        eval_one(&unlocked, TEAM_APPS_LOCKED.id).outcome(),
        Outcome::Failed
    );

    // Rule 12 Insufficient: personal account plan gate
    let res = eval_one(&personal_account_inputs(now), TEAM_APPS_LOCKED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Rule 13 Fail: pending invitation older than maxPendingInvitationDays
    let mut stale_inv = northwind_passing_inputs(now);
    stale_inv.team_invitations.get_mut("team-nw-1").unwrap()[0].created_at =
        now - ChronoDuration::days(30);
    assert_eq!(
        eval_one(&stale_inv, STALE_TEAM_INVITATIONS.id).outcome(),
        Outcome::Failed
    );

    // Rule 13 Insufficient: personal account plan gate & unset param
    let res = eval_one(&personal_account_inputs(now), STALE_TEAM_INVITATIONS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    let mut unset13 = northwind_passing_inputs(now);
    unset13.parameters.max_pending_invitation_days = None;
    assert_eq!(
        eval_one(&unset13, STALE_TEAM_INVITATIONS.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn rule_14_and_15_connector_oauth_tokens_and_ssh_keys() {
    let now = Utc::now();

    // Rule 14 Fail: broad scope (`write`) or stale token or missing expiry
    let mut broad = northwind_passing_inputs(now);
    broad.oauth_authorizations[0].scope = vec!["write".to_owned()];
    assert_eq!(
        eval_one(&broad, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id).outcome(),
        Outcome::Failed
    );
    let mut no_exp = northwind_passing_inputs(now);
    no_exp.oauth_authorizations[0].access_token_expires_in = None;
    assert_eq!(
        eval_one(&no_exp, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id).outcome(),
        Outcome::Failed
    );

    // Rule 14 Insufficient: 403 PermissionDenied & unset maxTokenAgeDays
    let mut perm14 = northwind_passing_inputs(now);
    perm14.oauth_authorizations.clear();
    perm14.oauth_authorizations_error = Some(SourceError::PermissionDenied);
    let res = eval_one(&perm14, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    let mut unset14 = northwind_passing_inputs(now);
    unset14.parameters.max_token_age_days = None;
    assert_eq!(
        eval_one(&unset14, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 15 Fail: unapproved SSH key
    let mut unapproved_key = northwind_passing_inputs(now);
    unapproved_key.ssh_keys.push(SshKey {
        id: "key-1".to_owned(),
        comment: Some("dev@laptop".to_owned()),
        fingerprint: "aa:bb:cc:dd".to_owned(),
        created_at: Some(now - ChronoDuration::days(5)),
        updated_at: Some(now - ChronoDuration::days(5)),
    });
    assert_eq!(
        eval_one(&unapproved_key, CONNECTOR_NO_STALE_SSH_KEYS.id).outcome(),
        Outcome::Failed
    );

    // Rule 15 Pass: approved fresh SSH key
    let mut approved_key = unapproved_key.clone();
    approved_key.parameters.approved_key_fingerprints = Some(vec!["aa:bb:cc:dd".to_owned()]);
    assert_eq!(
        eval_one(&approved_key, CONNECTOR_NO_STALE_SSH_KEYS.id).outcome(),
        Outcome::Passed
    );

    // Rule 15 Insufficient: 403 PermissionDenied
    let mut perm15 = northwind_passing_inputs(now);
    perm15.ssh_keys_error = Some(SourceError::PermissionDenied);
    let res = eval_one(&perm15, CONNECTOR_NO_STALE_SSH_KEYS.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[test]
fn rule_16_17_18_19_private_space_network_and_isolation_cases() {
    let now = Utc::now();

    // Rule 16 Fail: 0.0.0.0/0 allow rule & overly broad /16 rule
    let mut open_internet = northwind_passing_inputs(now);
    open_internet.space_inbound_rulesets.insert(
        "spc-cedar-1".to_owned(),
        InboundRuleset {
            id: "rs-open".to_owned(),
            created_at: None,
            created_by: None,
            rules: vec![InboundRule {
                action: "allow".to_owned(),
                source: "0.0.0.0/0".to_owned(),
            }],
        },
    );
    assert_eq!(
        eval_one(&open_internet, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id).outcome(),
        Outcome::Failed
    );
    let mut broad_cidr = northwind_passing_inputs(now);
    broad_cidr
        .space_inbound_rulesets
        .get_mut("spc-cedar-1")
        .unwrap()
        .rules[0]
        .source = "10.0.0.0/16".to_owned();
    assert_eq!(
        eval_one(&broad_cidr, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id).outcome(),
        Outcome::Failed
    );
    // Rule 16 Plan gate & 403
    let res = eval_one(
        &personal_account_inputs(now),
        PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    let mut perm16 = northwind_passing_inputs(now);
    perm16.space_inbound_rulesets.clear();
    perm16
        .space_inbound_rulesets_errors
        .insert("spc-cedar-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm16, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Rule 17 Fail: production app in Common Runtime (space: None)
    let mut common_rt = northwind_passing_inputs(now);
    common_rt.apps[0].space = None;
    assert_eq!(
        eval_one(&common_rt, PRODUCTION_APPS_IN_PRIVATE_SPACE.id).outcome(),
        Outcome::Failed
    );
    // Rule 17 Plan gate: requireShieldSpace true when no Shield Space exists -> OutOfLicence
    let mut no_shield = northwind_passing_inputs(now);
    no_shield.parameters.require_shield_space = Some(true);
    let res = eval_one(&no_shield, PRODUCTION_APPS_IN_PRIVATE_SPACE.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Rule 18 Fail: designated internal app has internal_routing: false
    let mut public_internal = northwind_passing_inputs(now);
    public_internal.apps[1].internal_routing = Some(false);
    assert_eq!(
        eval_one(&public_internal, INTERNAL_APPS_USE_INTERNAL_ROUTING.id).outcome(),
        Outcome::Failed
    );
    // Rule 18 Plan gate: Fir-only spaces -> OutOfLicence
    let mut fir_only = northwind_passing_inputs(now);
    fir_only
        .spaces
        .retain(|space| space.generation.as_deref() == Some("fir"));
    let res = eval_one(&fir_only, INTERNAL_APPS_USE_INTERNAL_ROUTING.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Rule 19 Fail: Common Runtime standard-0 Postgres on Private Space app
    let mut public_pg = northwind_passing_inputs(now);
    public_pg.app_addons.get_mut("app-prod-1").unwrap()[0].plan_name =
        "heroku-postgresql:standard-0".to_owned();
    public_pg.team_addons.get_mut("team-nw-1").unwrap()[0].plan_name =
        "heroku-postgresql:standard-0".to_owned();
    assert_eq!(
        eval_one(&public_pg, PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id).outcome(),
        Outcome::Failed
    );
    // Rule 19 Insufficient: Postgres Advanced & 403 PermissionDenied
    let mut adv_pg = northwind_passing_inputs(now);
    adv_pg.app_addons.get_mut("app-prod-1").unwrap()[0].plan_name =
        "heroku-postgresql:advanced-1".to_owned();
    adv_pg.team_addons.get_mut("team-nw-1").unwrap()[0].plan_name =
        "heroku-postgresql:advanced-1".to_owned();
    assert_eq!(
        eval_one(&adv_pg, PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id).outcome(),
        Outcome::InsufficientEvidence
    );
    let mut perm19 = northwind_passing_inputs(now);
    perm19.app_addons.clear();
    perm19.team_addons.clear();
    perm19
        .app_addons_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm19, PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

#[test]
fn rule_20_21_22_tls_domains_sni_and_space_ciphers() {
    let now = Utc::now();

    // Rule 20 Fail: custom domain without ACM or SNI
    let mut no_tls = northwind_passing_inputs(now);
    no_tls.apps[0].acm = Some(false);
    no_tls.app_domains.get_mut("app-prod-1").unwrap()[0].acm_status = Some("failing".to_owned());
    no_tls.app_domains.get_mut("app-prod-1").unwrap()[0].sni_endpoint_id = None;
    assert_eq!(
        eval_one(&no_tls, CUSTOM_DOMAINS_TLS_ACTIVE.id).outcome(),
        Outcome::Failed
    );
    // Rule 20 Insufficient: SNI endpoint attached but 403 on sni-endpoints
    let mut sni_403 = northwind_passing_inputs(now);
    sni_403.apps[0].acm = Some(false);
    sni_403.app_sni_endpoints.clear();
    sni_403
        .app_sni_endpoints_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&sni_403, CUSTOM_DOMAINS_TLS_ACTIVE.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );

    // Rule 21 Fail: self-signed or expiring soon SNI certificate
    let mut self_signed = northwind_passing_inputs(now);
    self_signed.app_sni_endpoints.get_mut("app-prod-1").unwrap()[0]
        .ssl_cert
        .as_mut()
        .unwrap()
        .self_signed = Some(true);
    assert_eq!(
        eval_one(&self_signed, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id).outcome(),
        Outcome::Failed
    );
    let mut expiring = northwind_passing_inputs(now);
    expiring.app_sni_endpoints.get_mut("app-prod-1").unwrap()[0]
        .ssl_cert
        .as_mut()
        .unwrap()
        .expires_at = Some(now + ChronoDuration::days(5));
    assert_eq!(
        eval_one(&expiring, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id).outcome(),
        Outcome::Failed
    );
    // Rule 21 Insufficient: 403 on sni-endpoints (naming Manage permission) & unset threshold
    let res = eval_one(&sni_403, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("App Manage"))
    );
    let mut unset21 = northwind_passing_inputs(now);
    unset21.parameters.min_cert_days_remaining = None;
    assert_eq!(
        eval_one(&unset21, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 22 Fail: deprecated spaces-tls-legacy enabled
    let mut legacy_tls = northwind_passing_inputs(now);
    legacy_tls.app_features.get_mut("app-prod-1").unwrap()[1].enabled = true;
    assert_eq!(
        eval_one(&legacy_tls, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id).outcome(),
        Outcome::Failed
    );
    // Rule 22 Plan gate: no Cedar Private Space apps -> OutOfLicence
    let res = eval_one(
        &personal_account_inputs(now),
        PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
}

#[test]
fn rule_23_24_25_postgres_and_kvs_tiers_and_plan_gates() {
    let now = Utc::now();

    // Rule 23 Fail: Essential Postgres on production app
    let mut ess_pg = northwind_passing_inputs(now);
    ess_pg.app_addons.get_mut("app-prod-1").unwrap()[0].plan_name =
        "heroku-postgresql:essential-0".to_owned();
    ess_pg.team_addons.get_mut("team-nw-1").unwrap()[0].plan_name =
        "heroku-postgresql:essential-0".to_owned();
    assert_eq!(
        eval_one(&ess_pg, POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE.id).outcome(),
        Outcome::Failed
    );

    // Rule 24 Plan gate (CRITICAL!): workspace with ONLY Essential/Standard Postgres MUST return
    // OutOfLicence / InsufficientEvidence, NEVER Failed!
    let res = eval_one(&ess_pg, POSTGRES_HIGH_AVAILABILITY_TIER.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Rule 24 Fail: workspace HAS an HA Postgres, AND another prod app uses standard-0
    let mut mixed_ha = northwind_passing_inputs(now);
    mixed_ha
        .app_addons
        .get_mut("app-fir-1")
        .unwrap()
        .push(Addon {
            id: "add-pg-std".to_owned(),
            name: "postgresql-standard-1".to_owned(),
            addon_service_id: "svc-pg".to_owned(),
            addon_service_name: "heroku-postgresql".to_owned(),
            plan_name: "heroku-postgresql:standard-0".to_owned(),
            state: Some("provisioned".to_owned()),
            app_id: Some("app-fir-1".to_owned()),
            app_name: Some("nw-fir-prod".to_owned()),
            config_vars: vec!["DATABASE_URL".to_owned()],
            created_at: None,
            updated_at: None,
        });
    assert_eq!(
        eval_one(&mixed_ha, POSTGRES_HIGH_AVAILABILITY_TIER.id).outcome(),
        Outcome::Failed
    );

    // Rule 25 Plan gate (CRITICAL!): workspace with ONLY heroku-redis:mini MUST return
    // OutOfLicence / InsufficientEvidence, NEVER Failed!
    let mut mini_only = northwind_passing_inputs(now);
    mini_only.app_addons.get_mut("app-prod-1").unwrap()[1].plan_name =
        "heroku-redis:mini".to_owned();
    mini_only.team_addons.get_mut("team-nw-1").unwrap()[1].plan_name =
        "heroku-redis:mini".to_owned();
    let res = eval_one(&mini_only, KVS_PERSISTENCE_AND_HA_TIER.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );

    // Rule 25 Fail: workspace HAS a paid KVS AND another prod app uses non-exempt mini
    let mut mixed_kvs = northwind_passing_inputs(now);
    mixed_kvs
        .app_addons
        .get_mut("app-fir-1")
        .unwrap()
        .push(Addon {
            id: "add-kvs-mini".to_owned(),
            name: "redis-mini-1".to_owned(),
            addon_service_id: "svc-kvs".to_owned(),
            addon_service_name: "heroku-redis".to_owned(),
            plan_name: "heroku-redis:mini".to_owned(),
            state: Some("provisioned".to_owned()),
            app_id: Some("app-fir-1".to_owned()),
            app_name: Some("nw-fir-prod".to_owned()),
            config_vars: vec!["REDIS_URL".to_owned()],
            created_at: None,
            updated_at: None,
        });
    assert_eq!(
        eval_one(&mixed_kvs, KVS_PERSISTENCE_AND_HA_TIER.id).outcome(),
        Outcome::Failed
    );

    // Rules 23/24/25 MissingPermission on 403
    let mut perm_addons = northwind_passing_inputs(now);
    perm_addons.app_addons.clear();
    perm_addons.team_addons.clear();
    perm_addons
        .app_addons_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    for rule_id in [
        POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE.id,
        POSTGRES_HIGH_AVAILABILITY_TIER.id,
        KVS_PERSISTENCE_AND_HA_TIER.id,
    ] {
        let res = eval_one(&perm_addons, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
    }
}

#[test]
fn rule_26_27_28_stacks_log_drains_and_addon_controls() {
    let now = Utc::now();

    // Rule 26 Fail: EOL stack heroku-20
    let mut eol_stack = northwind_passing_inputs(now);
    eol_stack.apps[0].stack = Some("heroku-20".to_owned());
    assert_eq!(
        eval_one(&eol_stack, APPS_SUPPORTED_STACK.id).outcome(),
        Outcome::Failed
    );
    // Rule 26 Fail: deprecated heroku-22 with fail_on_deprecated_stack = true
    let mut dep_stack = northwind_passing_inputs(now);
    dep_stack.apps[0].stack = Some("heroku-22".to_owned());
    assert_eq!(
        eval_one(&dep_stack, APPS_SUPPORTED_STACK.id).outcome(),
        Outcome::Failed
    );
    // Rule 26 Insufficient: opaque stack `cnb` & rate limit error
    let mut cnb_stack = northwind_passing_inputs(now);
    cnb_stack.apps[0].stack = Some("cnb".to_owned());
    assert_eq!(
        eval_one(&cnb_stack, APPS_SUPPORTED_STACK.id).outcome(),
        Outcome::InsufficientEvidence
    );
    let mut rl_stack = northwind_passing_inputs(now);
    rl_stack.stacks.clear();
    rl_stack.stacks_error = Some(SourceError::RateLimited);
    let res = eval_one(&rl_stack, APPS_SUPPORTED_STACK.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );

    // Rule 27 Fail: #insecure drain, plaintext syslog:// drain, zero drains, Fir http:// drain
    let mut insecure_drain = northwind_passing_inputs(now);
    insecure_drain.app_log_drains.get_mut("app-prod-1").unwrap()[0].has_insecure_fragment = true;
    insecure_drain.app_log_drains.get_mut("app-prod-1").unwrap()[0].redacted_url =
        "syslog+tls://logs.siem.example:6514#insecure".to_owned();
    assert_eq!(
        eval_one(&insecure_drain, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id).outcome(),
        Outcome::Failed
    );
    let mut plain_fir = northwind_passing_inputs(now);
    plain_fir
        .space_telemetry_drains
        .get_mut("spc-fir-1")
        .unwrap()[0]
        .exporter_scheme = Some("http".to_owned());
    assert_eq!(
        eval_one(&plain_fir, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id).outcome(),
        Outcome::Failed
    );
    // Rule 27 Insufficient: Shield Private Space Cedar app with zero app-level drains
    let mut shield_app = northwind_passing_inputs(now);
    shield_app.apps[0].space.as_mut().unwrap().shield = Some(true);
    shield_app.spaces[0].shield = Some(true);
    shield_app
        .app_log_drains
        .insert("app-prod-1".to_owned(), vec![]);
    assert_eq!(
        eval_one(&shield_app, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id).outcome(),
        Outcome::InsufficientEvidence
    );
    // Rule 27 Insufficient: 403 PermissionDenied on log drains
    let mut perm27 = northwind_passing_inputs(now);
    perm27.app_log_drains.clear();
    perm27
        .app_log_drains_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm27, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("App Manage"))
    );

    // Rule 28 Fail: addons-controls disabled or unapproved add-on exception
    let mut off28 = northwind_passing_inputs(now);
    off28
        .team_preferences
        .get_mut("team-nw-1")
        .unwrap()
        .addons_controls = Some(false);
    assert_eq!(
        eval_one(&off28, TEAM_ADDON_CONTROLS_ENFORCED.id).outcome(),
        Outcome::Failed
    );
    let mut unapproved28 = northwind_passing_inputs(now);
    unapproved28
        .team_allowed_addon_services
        .get_mut("team-nw-1")
        .unwrap()
        .pop();
    assert_eq!(
        eval_one(&unapproved28, TEAM_ADDON_CONTROLS_ENFORCED.id).outcome(),
        Outcome::Failed
    );
    // Rule 28 Plan gate & 403
    let res = eval_one(
        &personal_account_inputs(now),
        TEAM_ADDON_CONTROLS_ENFORCED.id,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    let mut perm28 = northwind_passing_inputs(now);
    perm28.team_addons.clear();
    perm28
        .team_addons_errors
        .insert("team-nw-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&perm28, TEAM_ADDON_CONTROLS_ENFORCED.id);
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::MissingPermission)
    );
}

// ============================================================================
// 4. End-to-end HTTP collection, Pagination, 401/402/403/429 & Secret Redaction
// ============================================================================

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(self.0.clone())
    }
}

#[tokio::test]
async fn end_to_end_northwind_collection_passes_all_28_rules_and_redacts_every_secret() {
    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    let log_buf = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind Compliance",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;

    assert!(collected.failure.is_none());
    assert!(collected.complete);
    assert_eq!(collected.results.len(), 28);
    for result in &collected.results {
        assert_eq!(
            result.outcome(),
            Outcome::Passed,
            "rule {} did not pass: {:?}",
            result.collection().rule.id,
            result.observations()
        );
    }
    assert_portable_replay(&collected.results);
    assert_eq!(collected.receipt.replay(), collected.receipt);

    // Verify ZERO secret leakage across Debug, Receipt JSON, CheckResult JSON, observations, logs!
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let results_json = serde_json::to_string(&collected.results).unwrap();
    let captured_logs = String::from_utf8_lossy(&log_buf.0.lock().unwrap()).into_owned();
    let debug_token = format!("{token:?}");
    let debug_client = format!("{heroku:?}");

    for forbidden in [
        TOKEN,
        DRAIN_SECRET,
        TELEMETRY_HEADER_SECRET,
        OAUTH_LIST_SECRET,
        "d.secret-drain-token-999",
        "HRKU-refresh-secret-999",
        "grant-secret-code-123",
        "secret-archive-sig",
    ] {
        assert!(
            !receipt_json.contains(forbidden),
            "leaked {forbidden} in receipt"
        );
        assert!(
            !results_json.contains(forbidden),
            "leaked {forbidden} in results"
        );
        assert!(
            !captured_logs.contains(forbidden),
            "leaked {forbidden} in logs"
        );
        assert!(
            !debug_token.contains(forbidden),
            "leaked {forbidden} in token Debug"
        );
        assert!(
            !debug_client.contains(forbidden),
            "leaked {forbidden} in client Debug"
        );
    }

    // Verify Cedar log-drain URL credentials stripped cleanly while preserving scheme & host:port.
    let drains = collected
        .receipt
        .inputs
        .app_log_drains
        .get("app-prod-1")
        .unwrap();
    assert_eq!(drains[0].redacted_url, "https://logs.siem.example:8443");
    assert_eq!(drains[0].scheme, "https");
    assert!(!drains[0].has_insecure_fragment);
}

#[test]
fn drain_and_endpoint_redaction_strips_credentials_and_preserves_insecure_flag() {
    let (scheme, host_port, insecure, redacted) = redact_drain_url(
        "syslog+tls://user:s3cr3t@logs.papertrail.example:6514/ingest?token=abc#insecure",
    );
    assert_eq!(scheme, "syslog+tls");
    assert_eq!(host_port, "logs.papertrail.example:6514");
    assert!(insecure);
    assert_eq!(
        redacted,
        "syslog+tls://logs.papertrail.example:6514#insecure"
    );
    assert!(!redacted.contains("user"));
    assert!(!redacted.contains("s3cr3t"));
    assert!(!redacted.contains("token=abc"));

    let (ep_scheme, ep_redacted) =
        redact_endpoint_url("https://apiuser:topsecret@otlp.siem.example:4318/v1/logs?k=v");
    assert_eq!(ep_scheme, "https");
    assert_eq!(ep_redacted, "https://otlp.siem.example:4318");
    assert!(!ep_redacted.contains("topsecret"));
}

#[tokio::test]
async fn range_next_range_pagination_follows_206_pages_and_stops_on_gap_or_loop() {
    let fake = FakeHeroku::start().await;
    fake.set_range(
        "/stacks",
        None,
        vec![Page::partial(
            json!([{"id": "stk-1", "name": "heroku-24", "state": "public", "default": true}]),
            "id ]stk-1..; max=1",
        )],
    );
    fake.set_range(
        "/stacks",
        Some("id ]stk-1..; max=1"),
        vec![Page::ok(json!([
            {"id": "stk-2", "name": "heroku-26", "state": "public", "default": false}
        ]))],
    );

    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let listing = heroku.stacks(&token, deadline).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 2);
    assert_eq!(listing.items[0].name, "heroku-24");
    assert_eq!(listing.items[1].name, "heroku-26");
    assert_eq!(fake.hits("/stacks"), 2);

    // Loop guard: repeating the same Next-Range stops with PaginationGap.
    fake.set_range(
        "/teams",
        None,
        vec![Page::partial(
            json!([{"id": "t-1", "name": "team-a"}]),
            "id ]t-1..; max=1",
        )],
    );
    fake.set_range(
        "/teams",
        Some("id ]t-1..; max=1"),
        vec![Page::partial(
            json!([{"id": "t-2", "name": "team-b"}]),
            "id ]t-1..; max=1",
        )],
    );
    let looped = heroku.teams(&token, deadline).await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));
    assert_eq!(looped.items.len(), 2);

    // Page 2 failure returns PaginationGap while preserving page 1 items.
    fake.set_range(
        "/apps",
        None,
        vec![Page::partial(
            json!([{"id": "a-1", "name": "app-one"}]),
            "id ]a-1..; max=1",
        )],
    );
    fake.set_range(
        "/apps",
        Some("id ]a-1..; max=1"),
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "boom",
        )],
    );
    let partial_fail = heroku.apps(&token, deadline).await;
    assert_eq!(partial_fail.error, Some(SourceError::PaginationGap));
    assert_eq!(partial_fail.items.len(), 1);
}

#[tokio::test]
async fn http_error_classification_and_rate_limit_retry_after() {
    let fake = FakeHeroku::start().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 429 Retry-After: 0 retries and succeeds on next response.
    fake.set(
        "/stacks",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, "rate_limit", "slow down")
                .header("Retry-After", "0"),
            Page::ok(
                json!([{"id": "s1", "name": "heroku-24", "state": "public", "default": true}]),
            ),
        ],
    );
    let retried = heroku.stacks(&token, deadline).await;
    assert_eq!(retried.error, None);
    assert_eq!(retried.items.len(), 1);

    // Persistent 429 exhausts retries -> RateLimited.
    fake.set(
        "/teams",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS, "rate_limit", "limited")
                .header("Retry-After", "0"),
        ],
    );
    assert_eq!(
        heroku.teams(&token, deadline).await.error,
        Some(SourceError::RateLimited)
    );

    // 402 Payment Required -> PlanNotIncluded.
    fake.set(
        "/spaces",
        vec![Page::status(
            StatusCode::PAYMENT_REQUIRED,
            "payment_required",
            "upgrade",
        )],
    );
    assert_eq!(
        heroku.spaces(&token, deadline).await.error,
        Some(SourceError::PlanNotIncluded)
    );

    // 403 Forbidden -> PermissionDenied.
    fake.set(
        "/account/keys",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Insufficient scope",
        )],
    );
    assert_eq!(
        heroku.account_keys(&token, deadline).await.error,
        Some(SourceError::PermissionDenied)
    );

    // 401 Unauthorized -> Authentication (NEVER PermissionDenied!).
    fake.revoke();
    assert_eq!(
        heroku.account(&token, deadline).await,
        Err(SourceError::Authentication)
    );
}

#[tokio::test]
async fn minimal_viewer_preset_records_insufficient_evidence_never_failed_on_403() {
    let fake = FakeHeroku::start_northwind().await;
    // Simulate minimal strictly read-only RBAC preset: Team viewer + Enterprise view.
    let forbidden = || {
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Requires higher role",
        )]
    };
    fake.set("/teams/northwind-prod/identity-providers", forbidden());
    fake.set("/teams/northwind-prod/addons", forbidden());
    fake.set("/teams/northwind-prod/allowed-addon-services", forbidden());
    fake.set("/apps/app-prod-1/addons", forbidden());
    fake.set("/apps/app-prod-1/sni-endpoints", forbidden());
    fake.set("/apps/app-prod-1/log-drains", forbidden());
    fake.set("/enterprise-accounts/ent-nw-1/archives", forbidden());
    fake.set("/oauth/authorizations", forbidden());
    fake.set("/account/keys", forbidden());

    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind Viewer",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;

    assert!(collected.failure.is_none());
    assert!(
        collected.complete,
        "documented minimal Team viewer + Enterprise view preset must stay complete"
    );
    assert_eq!(collected.health.state, HealthState::Verified);
    for result in &collected.results {
        assert_ne!(
            result.outcome(),
            Outcome::Failed,
            "minimal viewer preset must NEVER fail rule {} on 403",
            result.collection().rule.id
        );
    }
    for perm_gated in [
        SSO_CONFIGURED.id,
        ENTERPRISE_AUDIT_TRAIL_ACTIVE.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id,
        APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id,
        TEAM_ADDON_CONTROLS_ENFORCED.id,
    ] {
        let res = find_rule(&collected.results, perm_gated);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::MissingPermission)
        );
    }
    assert_portable_replay(&collected.results);
}

// ============================================================================
// 5. Bounds, Vendor Schemas, 3VL, Export Trimming, Transport & Security Tests
// ============================================================================

#[tokio::test]
async fn probe_live_reports_verified_refused_unreadable_and_unreachable() {
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_path = write_token_file(dir.path(), TOKEN);

    let cfg = Config::fixture("northwind", fake.origin.clone(), token_path.clone());
    assert_eq!(cfg.probe_live().await, LiveProbeOutcome::Verified);

    // 500 -> Unreachable.
    fake.set(
        "/account",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "boom",
        )],
    );
    assert_eq!(cfg.probe_live().await, LiveProbeOutcome::Unreachable);

    // 401 -> CredentialRefused.
    fake.revoke();
    assert_eq!(cfg.probe_live().await, LiveProbeOutcome::CredentialRefused);

    // Missing file -> CredentialUnreadable.
    let missing_cfg = Config::fixture(
        "northwind",
        fake.origin.clone(),
        dir.path().join("missing-token"),
    );
    assert_eq!(
        missing_cfg.probe_live().await,
        LiveProbeOutcome::CredentialUnreadable
    );
}

#[test]
fn parameters_validate_bounds_and_u32_max_replay_never_panics_or_ooms() {
    let now = Utc::now();
    assert!(northwind_parameters().validate(now).is_ok());

    let cases: Vec<(Parameters, &str)> = vec![
        (
            Parameters {
                min_ipv4_prefix_length: Some(33),
                ..Parameters::default()
            },
            "invalid_min_ipv4_prefix_length",
        ),
        (
            Parameters {
                min_ipv4_prefix_length: Some(u8::MAX),
                ..Parameters::default()
            },
            "invalid_min_ipv4_prefix_length",
        ),
        (
            Parameters {
                min_archive_months: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_min_archive_months",
        ),
        (
            Parameters {
                leaver_grace_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_leaver_grace_days",
        ),
        (
            Parameters {
                max_pending_invitation_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_pending_invitation_days",
        ),
        (
            Parameters {
                max_token_age_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_token_age_days",
        ),
        (
            Parameters {
                max_ssh_key_age_days: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_max_ssh_key_age_days",
        ),
        (
            Parameters {
                min_cert_days_remaining: Some(u32::MAX),
                ..Parameters::default()
            },
            "invalid_min_cert_days_remaining",
        ),
        (
            Parameters {
                min_team_admins: Some(5),
                max_team_admins: Some(2),
                ..Parameters::default()
            },
            "invalid_team_admin_bounds",
        ),
        (
            Parameters {
                min_enterprise_managers: Some(4),
                max_enterprise_managers: Some(1),
                ..Parameters::default()
            },
            "invalid_enterprise_manager_bounds",
        ),
    ];
    for (params, expected_err) in cases {
        assert_eq!(
            params.validate(now).map_err(|code| code.as_str()),
            Err(expected_err)
        );
    }

    // Admin/manager bounds accept u32::MAX when min <= max (no arbitrary cap).
    let huge_counts = Parameters {
        min_team_admins: Some(1),
        max_team_admins: Some(u32::MAX),
        min_enterprise_managers: Some(1),
        max_enterprise_managers: Some(u32::MAX),
        ..Parameters::default()
    };
    assert!(huge_counts.validate(now).is_ok());

    // Offline evaluation & replay with u32::MAX on every numeric parameter never panics or OOMs.
    let mut extreme = northwind_passing_inputs(now);
    extreme.parameters.min_archive_months = Some(u32::MAX);
    extreme.parameters.leaver_grace_days = Some(u32::MAX);
    extreme.parameters.max_pending_invitation_days = Some(u32::MAX);
    extreme.parameters.max_token_age_days = Some(u32::MAX);
    extreme.parameters.max_ssh_key_age_days = Some(u32::MAX);
    extreme.parameters.min_cert_days_remaining = Some(u32::MAX);
    extreme.parameters.min_ipv4_prefix_length = Some(u8::MAX);
    extreme.parameters.max_team_admins = Some(u32::MAX);
    extreme.parameters.max_enterprise_managers = Some(u32::MAX);

    let results = evaluate_all(&extreme, now, now);
    assert_eq!(results.len(), 28);
    for rule_id in [
        LEAVERS_REMOVED.id,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id,
        STALE_TEAM_INVITATIONS.id,
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id,
        CONNECTOR_NO_STALE_SSH_KEYS.id,
        PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id,
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id,
    ] {
        let res = find_rule(&results, rule_id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "expected {rule_id} to return InsufficientEvidence on u32::MAX"
        );
    }
    let receipt = Receipt::new(extreme);
    assert_eq!(receipt.replay(), receipt);
}

#[tokio::test]
async fn vendor_schema_allowed_addon_services_archives_and_nullable_arrays_decode() {
    let fake = FakeHeroku::start_northwind().await;
    let now = Utc::now();

    // Null JSON arrays across documented nullable fields decode to empty Vec cleanly.
    fake.set(
        "/apps/app-prod-1/sni-endpoints",
        vec![Page::ok(json!([{
            "id": "sni-null",
            "name": "sni-null-domains",
            "domains": null,
            "ssl_cert": {
                "id": "cert-null",
                "ca_signed?": true,
                "self_signed?": false,
                "cert_domains": null,
                "starts_at": (now - ChronoDuration::days(10)).to_rfc3339(),
                "expires_at": (now + ChronoDuration::days(80)).to_rfc3339()
            }
        }]))],
    );
    fake.set(
        "/apps/app-prod-1/addons",
        vec![Page::ok(json!([{
            "id": "add-pg-1",
            "name": "postgresql-private-1",
            "addon_service": {"id": "svc-pg", "name": "heroku-postgresql"},
            "plan": {"id": "plan-pg", "name": "heroku-postgresql:private-0"},
            "state": "provisioned",
            "app": {"id": "app-prod-1", "name": "nw-prod-api"},
            "config_vars": null
        }]))],
    );
    fake.set(
        "/enterprise-accounts",
        vec![Page::ok(json!([{
            "id": "ent-nw-1",
            "name": "northwind-enterprise",
            "permissions": null,
            "required_email_domains": null
        }]))],
    );
    fake.set(
        "/oauth/authorizations",
        vec![Page::ok(json!([{
            "id": "oauth-null",
            "scope": null,
            "created_at": (now - ChronoDuration::days(5)).to_rfc3339()
        }]))],
    );

    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let allowed = heroku
        .team_allowed_addon_services("northwind-prod", &token, deadline)
        .await;
    assert_eq!(allowed.error, None);
    assert_eq!(allowed.items.len(), 2);
    assert_eq!(allowed.items[0].id, "svc-pg");
    assert_eq!(allowed.items[0].name, "heroku-postgresql");

    let archives = heroku
        .enterprise_account_archives("ent-nw-1", &token, deadline)
        .await;
    assert_eq!(archives.error, None);
    assert_eq!(archives.items.len(), 4);
    assert_eq!(
        archives.items[0].id,
        format!(
            "{:04}-{:02}",
            archives.items[0].year, archives.items[0].month
        )
    );

    let snis = heroku
        .app_sni_endpoints("app-prod-1", &token, deadline)
        .await;
    assert_eq!(snis.error, None);
    assert!(snis.items[0].domains.is_empty());
    assert!(
        snis.items[0]
            .ssl_cert
            .as_ref()
            .unwrap()
            .cert_domains
            .is_empty()
    );

    let addons = heroku.app_addons("app-prod-1", &token, deadline).await;
    assert_eq!(addons.error, None);
    assert!(addons.items[0].config_vars.is_empty());

    let ents = heroku.enterprise_accounts(&token, deadline).await;
    assert_eq!(ents.error, None);
    assert!(ents.items[0].permissions.is_empty());
    assert!(ents.items[0].required_email_domains.is_empty());

    let oauth = heroku.oauth_authorizations(&token, deadline).await;
    assert_eq!(oauth.error, None);
    assert!(oauth.items[0].scope.is_empty());

    // Required top-level list wrapper: 200 with `{}` or `null` MUST return InvalidResponse.
    fake.set("/apps", vec![Page::raw(StatusCode::OK, "{}")]);
    assert_eq!(
        heroku.apps(&token, deadline).await.error,
        Some(SourceError::InvalidResponse)
    );
    fake.set("/teams", vec![Page::raw(StatusCode::OK, "null")]);
    assert_eq!(
        heroku.teams(&token, deadline).await.error,
        Some(SourceError::InvalidResponse)
    );
}

#[test]
fn large_population_observations_bound_within_portable_max_bytes_with_failures_first() {
    let now = Utc::now();
    let mut inputs = northwind_passing_inputs(now);
    let members = inputs.team_members.get_mut("team-nw-1").unwrap();
    for i in 0..200 {
        members.push(TeamMember {
            id: format!("tm-absent-{i:04}"),
            user_id: Some(format!("usr-absent-{i:04}")),
            email: format!("user-absent-{i:04}@northwind.example"),
            member_role: Some("member".to_owned()),
            two_factor_authentication: None,
            federated: Some(false),
            identity_provider: None,
        });
    }
    for i in 0..600 {
        members.push(TeamMember {
            id: format!("tm-fail-{i:04}"),
            user_id: Some(format!("usr-fail-{i:04}")),
            email: format!("user-noncompliant-{i:04}@northwind.example"),
            member_role: Some("member".to_owned()),
            two_factor_authentication: Some(false),
            federated: Some(false),
            identity_provider: None,
        });
    }
    let res = eval_one(&inputs, ALL_MEMBERS_MFA_OR_SSO.id);
    assert_eq!(res.outcome(), Outcome::Failed);
    let max_ws = "wwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwwww";
    assert!(portable::fits(max_ws, &res));
    let bundle = portable::export(max_ws, &res).expect("large population export must fit");
    let encoded = serde_json::to_vec(&bundle).unwrap();
    assert!(
        encoded.len() <= 65_536,
        "exported bundle exceeded 64 KiB: {}",
        encoded.len()
    );
    let sha256_prefixed = |bytes: &[u8]| {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut out = String::from("sha256:");
        for byte in digest.as_ref() {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    };
    let expected_digest = sha256_prefixed(&encoded);
    let verified = portable::verify(&encoded[..], &expected_digest, RULES.iter().copied())
        .expect("verify bundle");
    assert_eq!(verified.outcome, Outcome::Failed);
    let omitted = res
        .observations()
        .iter()
        .find(|obs| obs.key == "observations-not-listed")
        .expect("expected observations-not-listed row");
    assert!(omitted.detail.contains("not listed"));
    assert!(
        res.observations().iter().any(|obs| obs.key == "summary"),
        "summary observation must be retained during export trimming"
    );
    let fail_kept = res
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("fail-"))
        .count();
    let non_fail_kept = res
        .observations()
        .iter()
        .filter(|obs| obs.key.starts_with("mfa-absent-"))
        .count();
    assert!(
        fail_kept > 0 && non_fail_kept == 0,
        "failing observations must be prioritized ahead of non-failing rows when trimming (fail_kept={fail_kept}, non_fail_kept={non_fail_kept})"
    );

    // Tampering with exported bundle JSON must be caught by portable::verify and Bundle::replay.
    let mut tampered_bundle = bundle;
    tampered_bundle.record["outcome"] = json!("passed");
    assert!(tampered_bundle.replay(RULES.iter().copied()).is_err());
    let tampered_bytes = serde_json::to_vec(&tampered_bundle).unwrap();
    let tampered_digest = sha256_prefixed(&tampered_bytes);
    assert!(
        portable::verify(&tampered_bytes[..], &expected_digest, RULES.iter().copied()).is_err()
    );
    assert!(
        portable::verify(&tampered_bytes[..], &tampered_digest, RULES.iter().copied()).is_err()
    );

    // Tampering with stored Receipt assessment must be caught by Receipt::replay.
    let mut receipt = Receipt::new(inputs);
    let target = receipt
        .assessments
        .iter_mut()
        .find(|item| item.rule_id == ALL_MEMBERS_MFA_OR_SSO.id)
        .expect("missing assessment");
    assert_eq!(target.outcome, super::rules::RuleOutcome::Failed);
    target.outcome = super::rules::RuleOutcome::Passed;
    assert_ne!(receipt.replay(), receipt);
}

#[tokio::test]
async fn absent_hr_roster_stays_complete_while_core_403_degrades_health() {
    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    // Absent HR roster must not fail complete or degrade connection health.
    let no_hr = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind",
        northwind_parameters(),
        None,
        Some(&token),
        deadline,
    )
    .await;
    assert!(no_hr.complete);
    assert_eq!(no_hr.health.state, HealthState::Verified);
    let leavers = find_rule(&no_hr.results, LEAVERS_REMOVED.id);
    assert_eq!(leavers.outcome(), Outcome::InsufficientEvidence);
    assert!(
        leavers
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Core endpoint 403 (/teams) MUST mark complete = false and Degraded(MissingPermission).
    fake.set(
        "/teams",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Missing core read scope",
        )],
    );
    let core_403 = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;
    assert!(!core_403.complete);
    assert_eq!(core_403.health.state, HealthState::Degraded);
    assert_eq!(
        core_403.health.reason,
        Some(CoverageReason::MissingPermission)
    );
}

#[tokio::test]
async fn collection_union_enriched_fir_enterprise_teams_error_and_plan_inference() {
    let fake = FakeHeroku::start_northwind().await;
    let now = Utc::now();

    // 1. Active team app absent from GET /apps whose Fir generation comes only from GET /spaces.
    fake.set(
        "/apps",
        vec![Page::ok(json!([{
            "id": "app-prod-1",
            "name": "nw-prod-api",
            "team": {"id": "team-nw-1", "name": "northwind-prod"},
            "space": {"id": "spc-cedar-1", "name": "nw-cedar-space", "shield": false},
            "generation": {"name": "cedar"},
            "stack": {"name": "heroku-24"},
            "build_stack": {"name": "heroku-24"},
            "acm": true,
            "internal_routing": false
        }]))],
    );
    fake.set(
        "/teams/northwind-prod/apps",
        vec![Page::ok(json!([
            {
                "id": "app-prod-1",
                "name": "nw-prod-api",
                "locked": true,
                "internal_routing": false,
                "space": {"id": "spc-cedar-1", "name": "nw-cedar-space"},
                "stack": {"name": "heroku-24"},
                "build_stack": {"name": "heroku-24"}
            },
            {
                "id": "app-fir-only",
                "name": "nw-fir-prod",
                "locked": true,
                "internal_routing": false,
                "space": {"id": "spc-fir-1", "name": "nw-fir-space"},
                "stack": {"name": "heroku-24"},
                "build_stack": {"name": "heroku-24"}
            }
        ]))],
    );
    fake.set(
        "/teams/apps/app-fir-only/collaborators",
        vec![Page::ok(json!([]))],
    );
    fake.set("/apps/app-fir-only/addons", vec![Page::ok(json!([]))]);
    fake.set("/apps/app-fir-only/domains", vec![Page::ok(json!([]))]);
    fake.set(
        "/apps/app-fir-only/sni-endpoints",
        vec![Page::ok(json!([]))],
    );
    fake.set(
        "/apps/app-fir-only/telemetry-drains",
        vec![Page::ok(json!([]))],
    );

    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind",
        northwind_parameters(),
        Some(northwind_hr_roster(now)),
        Some(&token),
        deadline,
    )
    .await;
    assert!(
        collected
            .receipt
            .inputs
            .app_telemetry_drains
            .contains_key("app-fir-only")
    );
    assert_eq!(fake.hits("/apps/app-fir-only/log-drains"), 0);
    assert_eq!(
        find_rule(
            &collected.results,
            APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id
        )
        .outcome(),
        Outcome::Passed
    );

    // 2. GET /enterprise-accounts/{id}/teams failure propagates into team rules.
    fake.set(
        "/enterprise-accounts/ent-nw-1/teams",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "boom",
        )],
    );
    let ent_err = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind",
        northwind_parameters(),
        Some(northwind_hr_roster(now)),
        Some(&token),
        deadline,
    )
    .await;
    assert!(
        ent_err
            .receipt
            .inputs
            .enterprise_teams_errors
            .contains_key("ent-nw-1")
    );
    for rule_id in [
        ADMINS_MFA_OR_SSO.id,
        ADMIN_COUNT_BOUNDED.id,
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id,
        SSO_CONFIGURED.id,
        ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id,
        TEAM_APPS_LOCKED.id,
        STALE_TEAM_INVITATIONS.id,
        TEAM_ADDON_CONTROLS_ENFORCED.id,
    ] {
        assert_eq!(
            find_rule(&ent_err.results, rule_id).outcome(),
            Outcome::InsufficientEvidence,
            "expected {rule_id} to degrade on enterprise_teams_errors"
        );
    }

    // 3. Transient errors on /enterprise-accounts and /teams never downgrade inferred plan to Personal.
    let transient_fake = FakeHeroku::start().await;
    transient_fake.set(
        "/account",
        vec![Page::ok(json!({
            "id": "acc-1",
            "email": "bot@northwind.example"
        }))],
    );
    transient_fake.set(
        "/enterprise-accounts",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "down",
        )],
    );
    transient_fake.set(
        "/teams",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "down",
        )],
    );
    transient_fake.set("/spaces", vec![Page::ok(json!([]))]);
    transient_fake.set("/stacks", vec![Page::ok(json!([]))]);
    transient_fake.set("/apps", vec![Page::ok(json!([]))]);
    transient_fake.set("/oauth/authorizations", vec![Page::ok(json!([]))]);
    transient_fake.set("/account/keys", vec![Page::ok(json!([]))]);
    let transient_client = Heroku::new(transient_fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let transient_res = collect_with_token(
        &transient_client,
        "acc-1",
        "Northwind",
        Parameters::default(),
        None,
        Some(&token),
        deadline,
    )
    .await;
    assert_eq!(transient_res.inferred_plan, None);

    // Explicit PlanNotIncluded + empty /teams infers Plan::Personal.
    transient_fake.set(
        "/enterprise-accounts",
        vec![Page::status(
            StatusCode::PAYMENT_REQUIRED,
            "payment_required",
            "enterprise required",
        )],
    );
    transient_fake.set("/teams", vec![Page::ok(json!([]))]);
    let personal_res = collect_with_token(
        &transient_client,
        "acc-1",
        "Northwind",
        Parameters::default(),
        None,
        Some(&token),
        deadline,
    )
    .await;
    assert_eq!(personal_res.inferred_plan, Some(Plan::Personal));

    // 4. Active app missing per-app data (and no error entry) records SourceUnavailable.
    let mut missing = northwind_passing_inputs(now);
    missing.app_sni_endpoints.remove("app-prod-1");
    missing.app_collaborators.remove("app-prod-1");
    missing.app_telemetry_drains.remove("app-fir-1");
    missing.space_telemetry_drains.remove("spc-fir-1");
    for rule_id in [
        LEAVERS_REMOVED.id,
        SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING.id,
        APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id,
    ] {
        let res = eval_one(&missing, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        assert!(
            res.collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::SourceUnavailable),
            "{rule_id}"
        );
    }
}

#[test]
fn rule_defects_teams_error_read_protected_and_events_invalid_response() {
    let now = Utc::now();

    // Rule 11 folds non-plan teams_error.
    let mut teams_err = northwind_passing_inputs(now);
    teams_err.teams.clear();
    teams_err.teams_error = Some(SourceError::Unavailable);
    let r11 = eval_one(&teams_err, ENTERPRISE_EMAIL_DOMAINS_RESTRICTED.id);
    assert_eq!(r11.outcome(), Outcome::InsufficientEvidence);
    assert!(
        r11.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Rule 14 flags read-protected scope (grants plaintext access to runtime config vars).
    let mut read_prot = northwind_passing_inputs(now);
    read_prot.oauth_authorizations[0].scope = vec!["read-protected".to_owned()];
    assert_eq!(
        eval_one(&read_prot, CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED.id).outcome(),
        Outcome::Failed
    );

    // Rule 9 maps SourceError::InvalidResponse on /events to SourceUnavailable / InsufficientEvidence.
    let mut bad_events = northwind_passing_inputs(now);
    bad_events.enterprise_events.clear();
    bad_events
        .enterprise_events_errors
        .insert("ent-nw-1".to_owned(), SourceError::InvalidResponse);
    let r9 = eval_one(&bad_events, ENTERPRISE_AUDIT_TRAIL_ACTIVE.id);
    assert_eq!(r9.outcome(), Outcome::InsufficientEvidence);
    assert!(
        r9.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
}

#[test]
fn fail_closed_3vl_and_not_before_enforcement_across_all_affected_rules() {
    let now = Utc::now();

    // Rule 7: missing IdP cert -> InsufficientEvidence; not_before > finished_at -> Failed.
    let mut missing_idp_cert = northwind_passing_inputs(now);
    let idp = &mut missing_idp_cert
        .team_identity_providers
        .get_mut("team-nw-1")
        .unwrap()[0];
    idp.certificate_not_before = None;
    idp.certificate_not_after = None;
    idp.certificate_parse_error = false;
    assert_eq!(
        eval_one(&missing_idp_cert, SSO_CONFIGURED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    let mut future_idp_cert = northwind_passing_inputs(now);
    future_idp_cert
        .team_identity_providers
        .get_mut("team-nw-1")
        .unwrap()[0]
        .certificate_not_before = Some(now + ChronoDuration::days(2));
    assert_eq!(
        eval_one(&future_idp_cert, SSO_CONFIGURED.id).outcome(),
        Outcome::Failed
    );

    // Rule 8: member.federated = None -> InsufficientEvidence (never Failed).
    let mut fed_none = northwind_passing_inputs(now);
    fed_none.team_members.get_mut("team-nw-1").unwrap()[0].federated = None;
    assert_eq!(
        eval_one(&fed_none, MEMBERS_SSO_FEDERATED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 17: space.shield = None with requireShieldSpace = true -> InsufficientEvidence.
    let mut shield_none = northwind_passing_inputs(now);
    shield_none.parameters.require_shield_space = Some(true);
    shield_none.spaces[0].shield = None;
    shield_none.apps[0].space.as_mut().unwrap().shield = None;
    let r17 = eval_one(&shield_none, PRODUCTION_APPS_IN_PRIVATE_SPACE.id);
    assert_eq!(r17.outcome(), Outcome::InsufficientEvidence);
    assert!(
        r17.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Rule 18: internal_routing = None in Private Space -> InsufficientEvidence (never Failed).
    let mut routing_none = northwind_passing_inputs(now);
    routing_none.apps[1].internal_routing = None;
    assert_eq!(
        eval_one(&routing_none, INTERNAL_APPS_USE_INTERNAL_ROUTING.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 19: space.shield = None with requireShieldDataPlans = true and private-* -> InsufficientEvidence.
    let mut addon_shield_none = northwind_passing_inputs(now);
    addon_shield_none.parameters.require_shield_data_plans = Some(true);
    addon_shield_none.spaces[0].shield = None;
    addon_shield_none.apps[0].space.as_mut().unwrap().shield = None;
    assert_eq!(
        eval_one(&addon_shield_none, PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 20: self_signed/ca_signed None -> InsufficientEvidence; starts_at > finished_at -> Failed;
    // missing app_sni_endpoints entry -> InsufficientEvidence.
    let mut sni_unknown = northwind_passing_inputs(now);
    sni_unknown.apps[0].acm = Some(false);
    let cert = sni_unknown.app_sni_endpoints.get_mut("app-prod-1").unwrap()[0]
        .ssl_cert
        .as_mut()
        .unwrap();
    cert.self_signed = None;
    cert.ca_signed = None;
    assert_eq!(
        eval_one(&sni_unknown, CUSTOM_DOMAINS_TLS_ACTIVE.id).outcome(),
        Outcome::InsufficientEvidence
    );

    let mut sni_future = northwind_passing_inputs(now);
    sni_future.apps[0].acm = Some(false);
    sni_future.app_sni_endpoints.get_mut("app-prod-1").unwrap()[0]
        .ssl_cert
        .as_mut()
        .unwrap()
        .starts_at = Some(now + ChronoDuration::days(1));
    assert_eq!(
        eval_one(&sni_future, CUSTOM_DOMAINS_TLS_ACTIVE.id).outcome(),
        Outcome::Failed
    );

    let mut sni_missing = northwind_passing_inputs(now);
    sni_missing.apps[0].acm = Some(false);
    sni_missing.app_sni_endpoints.remove("app-prod-1");
    let r20 = eval_one(&sni_missing, CUSTOM_DOMAINS_TLS_ACTIVE.id);
    assert_eq!(r20.outcome(), Outcome::InsufficientEvidence);
    assert!(
        r20.collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Rules 24 & 25: addon.state = None -> InsufficientEvidence (never fail-open Passed).
    let mut state_none = northwind_passing_inputs(now);
    state_none.app_addons.get_mut("app-prod-1").unwrap()[0].state = None;
    state_none.team_addons.get_mut("team-nw-1").unwrap()[0].state = None;
    state_none.app_addons.get_mut("app-prod-1").unwrap()[1].state = None;
    state_none.team_addons.get_mut("team-nw-1").unwrap()[1].state = None;
    assert_eq!(
        eval_one(&state_none, POSTGRES_HIGH_AVAILABILITY_TIER.id).outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        eval_one(&state_none, KVS_PERSISTENCE_AND_HA_TIER.id).outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 27: space.shield = None with zero app-level drains -> InsufficientEvidence.
    let mut drain_shield_none = northwind_passing_inputs(now);
    drain_shield_none.spaces[0].shield = None;
    drain_shield_none.apps[0].space.as_mut().unwrap().shield = None;
    drain_shield_none
        .app_log_drains
        .insert("app-prod-1".to_owned(), vec![]);
    assert_eq!(
        eval_one(
            &drain_shield_none,
            APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED.id
        )
        .outcome(),
        Outcome::InsufficientEvidence
    );

    // Rule 28: addons_controls = None -> InsufficientEvidence (never Failed).
    let mut controls_none = northwind_passing_inputs(now);
    controls_none
        .team_preferences
        .get_mut("team-nw-1")
        .unwrap()
        .addons_controls = None;
    assert_eq!(
        eval_one(&controls_none, TEAM_ADDON_CONTROLS_ENFORCED.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn unknown_and_advanced_postgres_plans_return_insufficient_evidence_naming_plan() {
    let now = Utc::now();
    for plan in [
        "heroku-postgresql:4g-performance",
        "heroku-postgresql:advanced-1",
        "heroku-postgresql:future-tier-99",
    ] {
        let mut inputs = northwind_passing_inputs(now);
        inputs.app_addons.get_mut("app-prod-1").unwrap()[0].plan_name = plan.to_owned();
        inputs.team_addons.get_mut("team-nw-1").unwrap()[0].plan_name = plan.to_owned();

        for rule_id in [
            PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id,
            POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE.id,
            POSTGRES_HIGH_AVAILABILITY_TIER.id,
        ] {
            let res = eval_one(&inputs, rule_id);
            assert_eq!(
                res.outcome(),
                Outcome::InsufficientEvidence,
                "{rule_id} must return InsufficientEvidence for {plan}"
            );
            assert!(
                res.observations()
                    .iter()
                    .any(|obs| obs.detail.contains(plan)),
                "{rule_id} observation must name plan {plan}: {:?}",
                res.observations()
            );
        }
    }
}

#[tokio::test]
async fn client_refuses_redirects_dot_segments_and_handles_pagination_and_body_timeouts() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let parsed = AccessToken::parse_and_wipe(format!("  {TOKEN}\n")).unwrap();
    assert_eq!(parsed.sealable(), TOKEN.as_bytes());
    assert!(!format!("{parsed:?}").contains(TOKEN));
    assert_eq!(AccessToken::from_opened(TOKEN.as_bytes()), Some(parsed));
    assert!(AccessToken::parse("   ").is_none());
    assert!(AccessToken::parse("bad\0token").is_none());
    assert!(AccessToken::parse("bad token").is_none());
    assert!(AccessToken::parse(&"a".repeat(8193)).is_none());

    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 1. HTTP 3xx redirect refused by Policy::none() without following Location.
    fake.set(
        "/account",
        vec![Page::redirect(StatusCode::FOUND, "/stacks")],
    );
    let stacks_before = fake.hits("/stacks");
    assert_eq!(
        heroku.account(&token, deadline).await,
        Err(SourceError::InvalidResponse)
    );
    assert_eq!(fake.hits("/stacks"), stacks_before);

    // 2. Empty, ".", and ".." path segments rejected before any HTTP call.
    for bad_seg in ["", ".", ".."] {
        assert_eq!(
            heroku.team_members(bad_seg, &token, deadline).await.error,
            Some(SourceError::InvalidResponse)
        );
        assert_eq!(
            heroku
                .space_inbound_ruleset(bad_seg, &token, deadline)
                .await,
            Err(SourceError::InvalidResponse)
        );
    }

    // 3. FakeHeroku enforces GET only (405) and ?day=YYYY-MM-DD on /events (400).
    let raw_http = reqwest::Client::new();
    let post_resp = raw_http
        .post(fake.origin.join("account").unwrap())
        .header("Accept", super::client::HEROKU_ACCEPT)
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    let bad_events_resp = raw_http
        .get(
            fake.origin
                .join("enterprise-accounts/ent-nw-1/events")
                .unwrap(),
        )
        .header("Accept", super::client::HEROKU_ACCEPT)
        .header("Authorization", format!("Bearer {TOKEN}"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_events_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Page 2+ HTTP 401 preserves SourceError::Authentication (not PaginationGap).
    fake.set_range(
        "/stacks",
        None,
        vec![Page::partial(
            json!([{"id": "stk-1", "name": "heroku-24", "state": "public", "default": true}]),
            "id ]stk-1..; max=1",
        )],
    );
    fake.set_range(
        "/stacks",
        Some("id ]stk-1..; max=1"),
        vec![Page::status(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "revoked mid-pagination",
        )],
    );
    let page2_auth = heroku.stacks(&token, deadline).await;
    assert_eq!(page2_auth.error, Some(SourceError::Authentication));

    // 5. Stalled 403 body respects deadline timeout_at.
    let listener_403 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_403 = listener_403.local_addr().unwrap();
    let srv_403 = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener_403.accept().await {
            let mut buf = [0u8; 512];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 100\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let client_403 = Heroku::new(url::Url::parse(&format!("http://{addr_403}")).unwrap())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let started = tokio::time::Instant::now();
    assert_eq!(
        client_403.account(&token, short_deadline).await,
        Err(SourceError::Unavailable)
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    srv_403.abort();

    // 6. Stalled 200 body after a 429 preserves SourceError::RateLimited.
    let listener_rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_rl = listener_rl.local_addr().unwrap();
    let srv_rl = tokio::spawn(async move {
        // Request 1: 429 Retry-After: 0
        if let Ok((mut s1, _)) = listener_rl.accept().await {
            let mut buf = [0u8; 512];
            let _ = s1.read(&mut buf).await;
            let _ = s1
                .write_all(
                    b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                )
                .await;
        }
        // Request 2: 200 headers with stalled body
        if let Ok((mut s2, _)) = listener_rl.accept().await {
            let mut buf = [0u8; 512];
            let _ = s2.read(&mut buf).await;
            let _ = s2
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
    let client_rl = Heroku::new(url::Url::parse(&format!("http://{addr_rl}")).unwrap())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let rl_deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    assert_eq!(
        client_rl.account(&token, rl_deadline).await,
        Err(SourceError::RateLimited)
    );
    srv_rl.abort();
}

#[test]
fn rule_10_current_month_enterprise_account_and_extreme_dates_never_panic() {
    let now = Utc::now();
    let month_start = NaiveDate::from_ymd_opt(now.year(), now.month(), 1)
        .unwrap()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();

    let (prev_year, prev_month) = if now.month() == 1 {
        (now.year() - 1, 12)
    } else {
        (now.year(), now.month() - 1)
    };

    // Enterprise Account created in the current calendar month (1st of month, today, or future
    // clock skew) with minArchiveMonths >= 1 must return InsufficientEvidence (`newer-account-*`)
    // without panicking in BTreeSet::range — including when `valid_months` is non-empty (contains
    // a prior-month archive inside `[start_idx, end_idx]`) while `eff_start > end_idx`.
    for (created_at, min_months, with_current_archive, with_prior_archive) in [
        (month_start, 3, false, false),
        (month_start, 1, true, true),
        (now, 3, false, true),
        (now + ChronoDuration::days(30), 6, true, true),
    ] {
        let mut inputs = northwind_passing_inputs(now);
        inputs.parameters.min_archive_months = Some(min_months);
        inputs.enterprise_accounts[0].created_at = Some(created_at);
        let mut archives = Vec::new();
        if with_prior_archive {
            archives.push(AuditArchive {
                id: format!("{prev_year:04}-{prev_month:02}"),
                year: prev_year,
                month: prev_month,
                created_at: Some(month_start),
                checksum: Some("sha256-prior-month".to_owned()),
                size: Some(1024),
                has_url: true,
            });
        }
        if with_current_archive {
            archives.push(AuditArchive {
                id: format!("{:04}-{:02}", now.year(), now.month()),
                year: now.year(),
                month: now.month(),
                created_at: Some(now),
                checksum: Some("sha256-current-month".to_owned()),
                size: Some(1024),
                has_url: true,
            });
        }
        inputs
            .enterprise_archives
            .insert("ent-nw-1".to_owned(), archives);

        let res = eval_one(&inputs, ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "expected InsufficientEvidence for created_at={created_at}, min_months={min_months}"
        );
        assert!(
            res.observations()
                .iter()
                .any(|obs| obs.key == "newer-account-ent-nw-1"),
            "expected newer-account-* observation, got: {:?}",
            res.observations()
        );
    }

    // Extreme provider dates and malformed archive months/years must never panic in any rule.
    let mut extreme = northwind_passing_inputs(now);
    extreme.enterprise_accounts[0].created_at = Some(DateTime::<Utc>::MAX_UTC);
    extreme.enterprise_archives.insert(
        "ent-nw-1".to_owned(),
        vec![
            AuditArchive {
                id: "min-year".to_owned(),
                year: i32::MIN,
                month: 1,
                created_at: Some(DateTime::<Utc>::MIN_UTC),
                checksum: Some("sha256-min".to_owned()),
                size: Some(64),
                has_url: true,
            },
            AuditArchive {
                id: "max-year".to_owned(),
                year: i32::MAX,
                month: 12,
                created_at: Some(DateTime::<Utc>::MAX_UTC),
                checksum: Some("sha256-max".to_owned()),
                size: Some(64),
                has_url: true,
            },
            AuditArchive {
                id: "bad-month-0".to_owned(),
                year: now.year(),
                month: 0,
                created_at: None,
                checksum: Some("sha256-m0".to_owned()),
                size: Some(64),
                has_url: true,
            },
            AuditArchive {
                id: "bad-month-13".to_owned(),
                year: now.year(),
                month: 13,
                created_at: None,
                checksum: Some("sha256-m13".to_owned()),
                size: Some(64),
                has_url: true,
            },
        ],
    );
    let inv = &mut extreme.team_invitations.get_mut("team-nw-1").unwrap()[0];
    inv.created_at = DateTime::<Utc>::MIN_UTC;
    let results = evaluate_all(&extreme, now, now);
    assert_eq!(results.len(), 28);
    assert_eq!(
        find_rule(&results, ENTERPRISE_AUDIT_ARCHIVES_RETAINED.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn rule_06_team_roster_error_missing_roster_and_personal_missing_account_do_not_false_fail() {
    let now = Utc::now();

    // 1. GET /teams/{team}/members failed while app collaborators succeeded with an internal admin:
    // must return InsufficientEvidence (NOT Failed).
    let mut roster_err = northwind_passing_inputs(now);
    roster_err.parameters.approved_collaborator_emails = Some(vec![]);
    roster_err.parameters.allowed_collaborator_domains = None;
    roster_err.team_members.remove("team-nw-1");
    roster_err
        .team_members_errors
        .insert("team-nw-1".to_owned(), SourceError::Unavailable);
    roster_err.app_collaborators.insert(
        "app-prod-1".to_owned(),
        vec![Collaborator {
            id: "col-admin".to_owned(),
            user_id: Some("usr-ana".to_owned()),
            user_email: "ana@northwind.example".to_owned(),
            user_federated: Some(true),
            collaborator_role: Some("admin".to_owned()),
            permissions: vec!["view".to_owned(), "manage".to_owned()],
            created_at: Some(now - ChronoDuration::days(10)),
            updated_at: Some(now - ChronoDuration::days(10)),
        }],
    );
    let res_err = eval_one(&roster_err, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(res_err.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res_err
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(
        !res_err
            .observations()
            .iter()
            .any(|obs| obs.key.starts_with("fail-collab-"))
    );
    assert!(
        res_err
            .observations()
            .iter()
            .any(|obs| obs.key == "undecided-collab-app-prod-1-col-admin")
    );

    // 2. When team roster failed AND an explicit external collaborator (`role: "collaborator"`) is
    // present and unapproved, fail ONLY the explicit external collaborator while keeping the
    // internal admin undecided and preserving SourceUnavailable coverage.
    let mut mixed = roster_err.clone();
    mixed
        .app_collaborators
        .get_mut("app-prod-1")
        .unwrap()
        .push(Collaborator {
            id: "col-ext".to_owned(),
            user_id: Some("usr-ext".to_owned()),
            user_email: "outsider@external.example".to_owned(),
            user_federated: Some(false),
            collaborator_role: Some("collaborator".to_owned()),
            permissions: vec!["view".to_owned()],
            created_at: Some(now - ChronoDuration::days(5)),
            updated_at: Some(now - ChronoDuration::days(5)),
        });
    let res_mixed = eval_one(&mixed, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(res_mixed.outcome(), Outcome::Failed);
    assert!(
        res_mixed
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(
        res_mixed
            .observations()
            .iter()
            .any(|obs| obs.key == "fail-collab-app-prod-1-col-ext")
    );
    assert!(
        !res_mixed
            .observations()
            .iter()
            .any(|obs| obs.key == "fail-collab-app-prod-1-col-admin")
    );
    assert!(
        res_mixed
            .observations()
            .iter()
            .any(|obs| obs.key == "undecided-collab-app-prod-1-col-admin")
    );

    // 3. Team roster absent without a `team_members_errors` entry must record SourceUnavailable
    // and treat non-"collaborator" entries as undecided (never Failed and never Passed).
    let mut absent_roster = roster_err.clone();
    absent_roster.team_members_errors.clear();
    let res_absent = eval_one(&absent_roster, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(res_absent.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res_absent
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // 4. Team app whose owning team is missing from `inputs.teams` altogether (no teams_error)
    // records SourceUnavailable and does not falsely fail internal members.
    let mut unlisted_team = absent_roster.clone();
    unlisted_team.teams.clear();
    let res_unlisted = eval_one(&unlisted_team, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(res_unlisted.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res_unlisted
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // 5. Personal app with `inputs.account = None` must treat collaborators as undecided
    // (`InsufficientEvidence` with `SourceUnavailable`), never `Failed`.
    let mut personal = personal_account_inputs(now);
    personal.account = None;
    personal.parameters.approved_collaborator_emails = Some(vec![]);
    personal.apps = vec![App {
        id: "app-solo-1".to_owned(),
        name: "solo-api".to_owned(),
        team_id: None,
        team_name: None,
        space: None,
        generation: Some("cedar".to_owned()),
        stack: Some("heroku-24".to_owned()),
        build_stack: Some("heroku-24".to_owned()),
        acm: Some(true),
        internal_routing: None,
        archived_at: None,
        released_at: None,
        region: Some("us".to_owned()),
    }];
    personal.app_collaborators.insert(
        "app-solo-1".to_owned(),
        vec![Collaborator {
            id: "col-owner".to_owned(),
            user_id: Some("acc-personal-1".to_owned()),
            user_email: "solo@northwind.example".to_owned(),
            user_federated: Some(false),
            collaborator_role: None,
            permissions: vec![],
            created_at: Some(now - ChronoDuration::days(10)),
            updated_at: Some(now - ChronoDuration::days(10)),
        }],
    );
    let res_personal_no_acct = eval_one(&personal, APP_COLLABORATORS_AUTHORIZED.id);
    assert_eq!(
        res_personal_no_acct.outcome(),
        Outcome::InsufficientEvidence
    );
    assert!(
        res_personal_no_acct
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
    assert!(
        res_personal_no_acct
            .observations()
            .iter()
            .any(|obs| obs.key == "undecided-collab-app-solo-1-col-owner")
    );

    // Restoring `inputs.account` with matching email lets the personal app pass cleanly.
    personal.account = personal_account_inputs(now).account;
    assert_eq!(
        eval_one(&personal, APP_COLLABORATORS_AUTHORIZED.id).outcome(),
        Outcome::Passed
    );
}

#[tokio::test]
async fn plan_inference_requires_clean_enterprise_accounts_before_teams_downgrade() {
    let fake = FakeHeroku::start_northwind().await;
    fake.set(
        "/enterprise-accounts",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "enterprise endpoint outage",
        )],
    );
    // `/teams` still succeeds with HTTP 200 and returns the Northwind team.
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    // `infer_plan` must return `Plan::Unknown` (never `Plan::Teams`) when `/enterprise-accounts`
    // returned HTTP 500, preserving an established `Enterprise` plan on verify.
    assert_eq!(infer_plan(&heroku, &token, deadline).await, Plan::Unknown);

    // `collect_with_token` must return `inferred_plan == None` (never `Some(Plan::Teams)`) under
    // the same partial outage, preserving an established `Enterprise` plan on run persistence.
    let collected = collect_with_token(
        &heroku,
        "acc-northwind-1",
        "Northwind",
        northwind_parameters(),
        Some(northwind_hr_roster(Utc::now())),
        Some(&token),
        deadline,
    )
    .await;
    assert_eq!(collected.inferred_plan, None);
    assert!(!collected.receipt.inputs.teams.is_empty());

    // When `/enterprise-accounts` cleanly returns HTTP 200 `[]` (or 402 `PlanNotIncluded`) while
    // `/teams` returns 200 with teams, both `infer_plan` and `collect_with_token` infer `Teams`.
    for ent_page in [
        Page::ok(json!([])),
        Page::status(
            StatusCode::PAYMENT_REQUIRED,
            "payment_required",
            "enterprise plan required",
        ),
    ] {
        fake.set("/enterprise-accounts", vec![ent_page]);
        assert_eq!(infer_plan(&heroku, &token, deadline).await, Plan::Teams);
        let teams_res = collect_with_token(
            &heroku,
            "acc-northwind-1",
            "Northwind",
            northwind_parameters(),
            Some(northwind_hr_roster(Utc::now())),
            Some(&token),
            deadline,
        )
        .await;
        assert_eq!(teams_res.inferred_plan, Some(Plan::Teams));
    }
}

// ============================================================================
// 6. Connector facts audit regression tests (F-06..F-09, F-35, F-37, F-38)
// ============================================================================

#[test]
fn f06_team_default_role_treats_null_as_implicit_member() {
    let now = Utc::now();

    // (a) `default_permission: None` (and whitespace-only) with `allowedDefaultRoles: ["viewer"]`
    // MUST fail and name Heroku's implicit 'member' default.
    for raw_default in [None, Some("   ".to_owned())] {
        let mut viewer_only = northwind_passing_inputs(now);
        viewer_only.parameters.allowed_default_roles = Some(vec!["viewer".to_owned()]);
        viewer_only.team_preferences.insert(
            "team-nw-1".to_owned(),
            TeamPreferences {
                default_permission: raw_default,
                addons_controls: Some(true),
            },
        );
        let res = eval_one(&viewer_only, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id);
        assert_eq!(res.outcome(), Outcome::Failed);
        assert!(
            res.observations().iter().any(|obs| {
                obs.key == "fail-team-default-role-team-nw-1"
                    && obs.detail.contains("'member'")
                    && !obs.detail.contains("'none'")
            }),
            "expected implicit 'member' failure observation: {:?}",
            res.observations()
        );
    }

    // (b) `default_permission: None` with `allowedDefaultRoles: ["member", "viewer"]` passes and
    // notes unset / implicit 'member' (never 'none').
    let mut member_allowed = northwind_passing_inputs(now);
    member_allowed.parameters.allowed_default_roles =
        Some(vec!["member".to_owned(), "viewer".to_owned()]);
    member_allowed.team_preferences.insert(
        "team-nw-1".to_owned(),
        TeamPreferences {
            default_permission: None,
            addons_controls: Some(true),
        },
    );
    let res = eval_one(&member_allowed, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert!(
        res.observations().iter().any(|obs| {
            obs.key == "ok-team-default-role-team-nw-1"
                && obs.detail.contains("unset")
                && obs.detail.contains("'member'")
                && !obs.detail.contains("'none'")
        }),
        "expected unset/'member' pass observation: {:?}",
        res.observations()
    );

    // (c) `default_permission: None` with `allowedDefaultRoles: None` passes with the same
    // accurate unset / implicit 'member' observation (never 'none').
    let mut unset_allowed = northwind_passing_inputs(now);
    unset_allowed.parameters.allowed_default_roles = None;
    unset_allowed.team_preferences.insert(
        "team-nw-1".to_owned(),
        TeamPreferences {
            default_permission: None,
            addons_controls: Some(true),
        },
    );
    let res = eval_one(&unset_allowed, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert!(
        res.observations().iter().any(|obs| {
            obs.key == "ok-team-default-role-team-nw-1"
                && obs.detail.contains("unset")
                && obs.detail.contains("'member'")
                && !obs.detail.contains("'none'")
        }),
        "expected unset/'member' pass observation: {:?}",
        res.observations()
    );
}

#[test]
fn f07_private_space_tls_rejects_spaces_tls_salesforce_and_requires_modern() {
    let now = Utc::now();

    // (a) `spaces-tls-salesforce: true`, `spaces-tls-modern: false` -> Failed naming static-RSA
    // and CBC-SHA1.
    let mut salesforce_only = northwind_passing_inputs(now);
    salesforce_only.app_features.insert(
        "app-prod-1".to_owned(),
        vec![
            AppFeature {
                id: "feat-sf-1".to_owned(),
                name: "spaces-tls-salesforce".to_owned(),
                enabled: true,
                state: Some("general".to_owned()),
            },
            AppFeature {
                id: "feat-mod-1".to_owned(),
                name: "spaces-tls-modern".to_owned(),
                enabled: false,
                state: Some("general".to_owned()),
            },
            AppFeature {
                id: "feat-leg-1".to_owned(),
                name: "spaces-tls-legacy".to_owned(),
                enabled: false,
                state: Some("general".to_owned()),
            },
        ],
    );
    let res = eval_one(&salesforce_only, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        res.observations().iter().any(|obs| {
            obs.key == "fail-tls-ciphers-app-prod-1"
                && obs.detail.contains("spaces-tls-salesforce")
                && obs.detail.contains("static-RSA")
                && obs.detail.contains("CBC-SHA1")
        }),
        "expected spaces-tls-salesforce failure naming static-RSA & CBC-SHA1: {:?}",
        res.observations()
    );

    // (b) `spaces-tls-modern: true`, deprecated features false -> Passed.
    let mut modern_ok = northwind_passing_inputs(now);
    modern_ok
        .app_features
        .get_mut("app-prod-1")
        .unwrap()
        .push(AppFeature {
            id: "feat-strict-1".to_owned(),
            name: "spaces-strict-tls".to_owned(),
            enabled: false,
            state: Some("general".to_owned()),
        });
    assert_eq!(
        eval_one(&modern_ok, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id).outcome(),
        Outcome::Passed
    );

    // (c) `spaces-strict-tls: true` -> Failed even when `spaces-tls-modern` is true.
    let mut strict_tls = modern_ok;
    strict_tls
        .app_features
        .get_mut("app-prod-1")
        .unwrap()
        .last_mut()
        .unwrap()
        .enabled = true;
    let res = eval_one(&strict_tls, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id);
    assert_eq!(res.outcome(), Outcome::Failed);
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("spaces-strict-tls")),
        "expected spaces-strict-tls failure: {:?}",
        res.observations()
    );
}

#[test]
fn f08_postgres_ha_exempts_followers_via_exempt_addons() {
    let now = Utc::now();

    let follower = Addon {
        id: "add-pg-follower-1".to_owned(),
        name: "postgresql-follower-standard-1".to_owned(),
        addon_service_id: "svc-pg".to_owned(),
        addon_service_name: "heroku-postgresql".to_owned(),
        plan_name: "heroku-postgresql:standard-0".to_owned(),
        state: Some("provisioned".to_owned()),
        app_id: Some("app-prod-1".to_owned()),
        app_name: Some("nw-prod-api".to_owned()),
        config_vars: vec!["HEROKU_POSTGRESQL_SILVER_URL".to_owned()],
        created_at: None,
        updated_at: None,
    };

    // Non-exempt Standard Postgres on production app fails.
    let mut with_follower = northwind_passing_inputs(now);
    with_follower
        .app_addons
        .get_mut("app-prod-1")
        .unwrap()
        .push(follower);
    assert_eq!(
        eval_one(&with_follower, POSTGRES_HIGH_AVAILABILITY_TIER.id).outcome(),
        Outcome::Failed
    );

    // Exempting the follower by name (case-insensitive) or ID allows the primary to pass.
    for exempt_entry in ["PostgreSQL-Follower-Standard-1", "add-pg-follower-1"] {
        let mut exempted = with_follower.clone();
        exempted.parameters.exempt_addons = Some(vec![exempt_entry.to_owned()]);
        let res = eval_one(&exempted, POSTGRES_HIGH_AVAILABILITY_TIER.id);
        assert_eq!(
            res.outcome(),
            Outcome::Passed,
            "expected Passed when follower exempted via {exempt_entry}: {:?}",
            res.observations()
        );
        assert!(
            res.observations().iter().any(|obs| {
                obs.key == "summary"
                    && obs.detail.contains("1 exempted")
                    && obs.detail.contains("heroku pg:info")
            }),
            "expected summary noting exemption and heroku pg:info caveat: {:?}",
            res.observations()
        );
    }

    // Exempting ALL production Postgres add-ons (`total == 0`) returns InsufficientEvidence,
    // never Passed.
    let mut all_exempt = northwind_passing_inputs(now);
    all_exempt.parameters.exempt_addons = Some(vec!["add-pg-1".to_owned()]);
    assert_eq!(
        eval_one(&all_exempt, POSTGRES_HIGH_AVAILABILITY_TIER.id).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn f09_apps_supported_stack_treats_opaque_build_stack_as_insufficient() {
    let now = Utc::now();

    for opaque in ["cnb", "container"] {
        let mut migrating = northwind_passing_inputs(now);
        migrating.apps[0].stack = Some("heroku-24".to_owned());
        migrating.apps[0].build_stack = Some(opaque.to_owned());
        let res = eval_one(&migrating, APPS_SUPPORTED_STACK.id);
        assert_eq!(
            res.outcome(),
            Outcome::InsufficientEvidence,
            "opaque build_stack '{opaque}' must return InsufficientEvidence, not Failed"
        );
        assert!(
            res.observations().iter().any(|obs| {
                obs.key == "opaque-stack-build_stack-app-prod-1" && obs.detail.contains(opaque)
            }),
            "expected opaque-stack-build_stack observation for {opaque}: {:?}",
            res.observations()
        );
    }

    // Opaque runtime `stack` must not mask an end-of-life `build_stack`.
    let mut opaque_runtime_eol_build = northwind_passing_inputs(now);
    opaque_runtime_eol_build.apps[0].stack = Some("cnb".to_owned());
    opaque_runtime_eol_build.apps[0].build_stack = Some("heroku-20".to_owned());
    assert_eq!(
        eval_one(&opaque_runtime_eol_build, APPS_SUPPORTED_STACK.id).outcome(),
        Outcome::Failed
    );
}

#[tokio::test]
async fn f35_verify_read_scope_and_probe_live_reject_identity_only_token() {
    let fake = FakeHeroku::start_northwind().await;
    let heroku = Heroku::new(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let token = AccessToken::parse(TOKEN).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // Bounded `Range: id ..; max=1;` returning 206 Partial Content with a JSON array succeeds.
    fake.set(
        "/apps",
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "unexpected",
            "expected bounded Range header",
        )],
    );
    fake.set_range(
        "/apps",
        Some("id ..; max=1;"),
        vec![Page::partial(
            json!([{"id": "app-1"}]),
            "id ]app-1..; max=1;",
        )],
    );
    assert_eq!(heroku.verify_read_scope(&token, deadline).await, Ok(()));

    // Non-array JSON body fails closed with InvalidResponse.
    fake.set_range(
        "/apps",
        Some("id ..; max=1;"),
        vec![Page::raw(StatusCode::OK, "{}")],
    );
    assert_eq!(
        heroku.verify_read_scope(&token, deadline).await,
        Err(SourceError::InvalidResponse)
    );

    // `identity`-only token: `GET /account` returns 200, `GET /apps` returns 403 ->
    // `verify_read_scope` returns PermissionDenied and `probe_live` returns CredentialRefused.
    fake.set_range(
        "/apps",
        Some("id ..; max=1;"),
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "The OAuth token does not have the required scope.",
        )],
    );
    assert_eq!(
        heroku.verify_read_scope(&token, deadline).await,
        Err(SourceError::PermissionDenied)
    );

    let dir = tempfile::tempdir().unwrap();
    let token_path = write_token_file(dir.path(), TOKEN);
    let cfg = Config::fixture("northwind", fake.origin.clone(), token_path);
    assert_eq!(cfg.probe_live().await, LiveProbeOutcome::CredentialRefused);

    // Transient 500 on `/apps` reports Unreachable.
    fake.set_range(
        "/apps",
        Some("id ..; max=1;"),
        vec![Page::status(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "upstream failure",
        )],
    );
    assert_eq!(cfg.probe_live().await, LiveProbeOutcome::Unreachable);
}

#[test]
fn f37_empty_private_space_inbound_ruleset_passes_as_deny_all() {
    let now = Utc::now();
    let mut deny_all = northwind_passing_inputs(now);
    deny_all.space_inbound_rulesets.insert(
        "spc-cedar-1".to_owned(),
        InboundRuleset {
            id: "rs-deny-all".to_owned(),
            created_at: None,
            created_by: None,
            rules: Vec::new(),
        },
    );
    let res = eval_one(&deny_all, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id);
    assert_eq!(res.outcome(), Outcome::Passed);
    assert_eq!(res.collection().coverage.state(), CoverageState::Complete);
    assert!(
        res.observations().iter().any(|obs| {
            obs.key == "ok-empty-ruleset-spc-cedar-1"
                && obs.detail.contains("rules: []")
                && obs.detail.contains("denies all inbound traffic")
        }),
        "expected compliant deny-all observation: {:?}",
        res.observations()
    );
}

#[test]
fn f38_team_addon_controls_403_hint_names_team_admin_only() {
    let now = Utc::now();

    let mut team_403 = northwind_passing_inputs(now);
    team_403.team_addons.clear();
    team_403.team_allowed_addon_services.clear();
    team_403
        .team_addons_errors
        .insert("team-nw-1".to_owned(), SourceError::PermissionDenied);
    team_403
        .team_allowed_addon_services_errors
        .insert("team-nw-1".to_owned(), SourceError::PermissionDenied);

    for rule_id in [
        PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id,
        POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE.id,
        POSTGRES_HIGH_AVAILABILITY_TIER.id,
        KVS_PERSISTENCE_AND_HA_TIER.id,
        TEAM_ADDON_CONTROLS_ENFORCED.id,
    ] {
        let res = eval_one(&team_403, rule_id);
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence, "{rule_id}");
        let team_gap_obs: Vec<_> = res
            .observations()
            .iter()
            .filter(|obs| {
                obs.key.starts_with("gap-team-addons-")
                    || obs.key.starts_with("gap-allowed-addons-")
            })
            .collect();
        assert!(
            !team_gap_obs.is_empty(),
            "expected team add-on 403 observation on {rule_id}: {:?}",
            res.observations()
        );
        for obs in team_gap_obs {
            assert!(
                obs.detail.contains("Team admin role with OAuth scope read"),
                "{rule_id} team 403 hint must name Team admin role: {}",
                obs.detail
            );
            assert!(
                !obs.detail.contains("Deploy") && !obs.detail.contains("Operate"),
                "{rule_id} team 403 hint must NOT mention App Deploy/Operate: {}",
                obs.detail
            );
        }
    }

    // Private Space `GET /spaces/{space}/inbound-ruleset` 403 also names Team admin role only.
    let mut space_403 = northwind_passing_inputs(now);
    space_403.space_inbound_rulesets.clear();
    space_403
        .space_inbound_rulesets_errors
        .insert("spc-cedar-1".to_owned(), SourceError::PermissionDenied);
    let space_res = eval_one(&space_403, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id);
    assert_eq!(space_res.outcome(), Outcome::InsufficientEvidence);
    let space_obs = space_res
        .observations()
        .iter()
        .find(|obs| obs.key == "gap-ruleset-spc-cedar-1")
        .expect("expected gap-ruleset-spc-cedar-1 observation");
    assert!(
        space_obs
            .detail
            .contains("Team admin role with OAuth scope read"),
        "inbound-ruleset 403 hint must name Team admin role: {}",
        space_obs.detail
    );
    assert!(
        !space_obs.detail.contains("Private Space read permission"),
        "inbound-ruleset 403 hint must not name nonexistent Private Space read permission: {}",
        space_obs.detail
    );

    // Per-app `GET /apps/{app}/addons` 403 continues to mention App Deploy/Operate.
    let mut app_403 = northwind_passing_inputs(now);
    app_403.app_addons.clear();
    app_403.team_addons.clear();
    app_403
        .app_addons_errors
        .insert("app-prod-1".to_owned(), SourceError::PermissionDenied);
    let res = eval_one(&app_403, PRIVATE_SPACE_DATA_ADDONS_ISOLATED.id);
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.key == "gap-addons-app-prod-1" && obs.detail.contains("Deploy/Operate")),
        "per-app add-on 403 should keep App Deploy/Operate hint: {:?}",
        res.observations()
    );
}

#[test]
fn pre_pr_v1_receipt_replays_identically_offline_while_v2_diverges() {
    // Pinned pre-PR @1 receipt fixture generated directly from commit `70baf547` (unversioned
    // assessments without `ruleVersion`).
    const PRE_PR_V1_RECEIPT_JSON: &str = include_str!("fixtures/pre_pr_v1_receipt.json");

    let v1_json: serde_json::Value = serde_json::from_str(PRE_PR_V1_RECEIPT_JSON)
        .expect("parse pre-PR @1 Heroku receipt fixture");
    let raw_assessments = v1_json["assessments"]
        .as_array()
        .expect("assessments array");
    assert_eq!(raw_assessments.len(), 28);
    assert!(
        raw_assessments
            .iter()
            .all(|entry| entry.get("ruleVersion").is_none()),
        "pre-PR @1 Heroku receipts omit ruleVersion"
    );

    // 1. Both verify_receipt_matches_replay and Receipt::replay() reproduce exact pre-PR @1
    //    assessments (outcome, coverage, coverage_reasons, description, absent rule_version).
    assert!(
        super::test_support::verify_receipt_matches_replay(v1_json.clone())
            .expect("verify pre-PR @1 Heroku receipt")
    );
    let v1_receipt: Receipt =
        serde_json::from_value(v1_json.clone()).expect("decode pre-PR @1 Heroku receipt");
    let replayed = v1_receipt.replay();
    assert_eq!(replayed, v1_receipt);

    // 2. Replayed @1 CheckResults preserve @1 rule versions, outcomes, coverage, and observations,
    //    and export to portable bundles verifiable via RULES + V1_RULES.
    let observed_at = v1_receipt.inputs.observed_at;
    let replayed_results = v1_receipt.replay_results(observed_at, observed_at);
    assert_eq!(replayed_results.len(), 28);
    for result in &replayed_results {
        assert!(result.collection().rule.version.ends_with("@1"));
        let bundle = portable::export("northwind", result).expect("export @1 replayed Heroku");
        let verified = bundle
            .replay(RULES.iter().copied().chain(V1_RULES.iter().copied()))
            .expect("@1 replayed bundle must verify via RULES + V1_RULES");
        assert_eq!(verified.outcome, result.outcome());
    }

    assert!(
        find_rule(&replayed_results, TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id)
            .observations()
            .iter()
            .any(|o| { o.key == "ok-team-default-role-team-nw-1" && o.detail.contains("'none'") })
    );
    assert!(
        find_rule(
            &replayed_results,
            PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id
        )
        .observations()
        .iter()
        .any(|o| o.key == "empty-ruleset-spc-cedar-1")
    );
    assert!(
        find_rule(&replayed_results, PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id)
            .observations()
            .iter()
            .any(|o| o.key == "summary" && o.detail.contains("2 modern, 0 non-modern"))
    );
    assert!(
        find_rule(&replayed_results, POSTGRES_HIGH_AVAILABILITY_TIER.id)
            .observations()
            .iter()
            .any(|o| {
                o.key == "fail-pg-ha-pg-follower-1"
                    && o.detail.contains("lack automatic multi-AZ HA failover")
            })
    );
    assert!(
        find_rule(&replayed_results, APPS_SUPPORTED_STACK.id)
            .observations()
            .iter()
            .any(|o| o.key == "fail-eol-build_stack-app-prod-1")
    );

    // 3. An explicit versioned @1 receipt (carrying ruleVersion: "...@1") also replays identically.
    let mut explicit_v1 = v1_receipt.clone();
    for (assessment, result) in explicit_v1
        .assessments
        .iter_mut()
        .zip(replayed_results.iter())
    {
        assessment.rule_version = Some(result.collection().rule.version.to_owned());
    }
    assert_eq!(explicit_v1.replay(), explicit_v1);

    // 4. Evaluating the exact same inputs under active @2 rules records @2 versions and diverges
    //    on all 5 bumped Heroku rules.
    let v2_receipt = Receipt::new(v1_receipt.inputs.clone());
    assert_eq!(v2_receipt.replay(), v2_receipt);
    fn assessment_of<'a>(receipt: &'a Receipt, id: &str) -> &'a super::rules::RuleAssessment {
        receipt
            .assessments
            .iter()
            .find(|a| a.rule_id == id)
            .unwrap_or_else(|| panic!("missing assessment for {id}"))
    }
    let expected_flips = [
        (
            TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE.id,
            super::rules::RuleOutcome::Passed,
            super::rules::RuleOutcome::Failed,
        ),
        (
            PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED.id,
            super::rules::RuleOutcome::InsufficientEvidence,
            super::rules::RuleOutcome::Passed,
        ),
        (
            PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id,
            super::rules::RuleOutcome::Passed,
            super::rules::RuleOutcome::Failed,
        ),
        (
            POSTGRES_HIGH_AVAILABILITY_TIER.id,
            super::rules::RuleOutcome::Failed,
            super::rules::RuleOutcome::Passed,
        ),
        (
            APPS_SUPPORTED_STACK.id,
            super::rules::RuleOutcome::Failed,
            super::rules::RuleOutcome::InsufficientEvidence,
        ),
    ];
    for (rule_id, v1_outcome, v2_outcome) in expected_flips {
        let a1 = assessment_of(&replayed, rule_id);
        let a2 = assessment_of(&v2_receipt, rule_id);
        assert_eq!(a1.rule_version, None);
        assert!(
            a2.rule_version
                .as_deref()
                .is_some_and(|v| v.ends_with("@2")),
            "{rule_id} @2 version"
        );
        assert_eq!(a1.outcome, v1_outcome, "{rule_id} @1 outcome");
        assert_eq!(a2.outcome, v2_outcome, "{rule_id} @2 outcome");
    }

    // 5. Tampering the pre-PR @1 JSON or stripping/corrupting a @2 ruleVersion fails replay.
    let mut tampered_v1 = v1_json;
    tampered_v1["assessments"][21]["outcome"] = json!("failed");
    assert!(
        !super::test_support::verify_receipt_matches_replay(tampered_v1)
            .expect("verify tampered pre-PR @1 Heroku receipt")
    );

    let mut stripped_one = v2_receipt.clone();
    stripped_one
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id)
        .unwrap()
        .rule_version = None;
    assert_ne!(stripped_one.replay(), stripped_one);

    let mut unknown_ver = v2_receipt;
    unknown_ver
        .assessments
        .iter_mut()
        .find(|a| a.rule_id == PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN.id)
        .unwrap()
        .rule_version = Some("heroku-private-space-tls-cipher-suite-modern@99".to_owned());
    assert_ne!(unknown_ver.replay(), unknown_ver);
}

#[test]
fn rule_28_allowlist_exceptions_distinguishes_unset_from_false() {
    let now = Utc::now();
    let mut inputs = northwind_passing_inputs(now);
    // Keep addons_controls = true and remove one allowed add-on service so a provisioned
    // add-on sits outside the allowlist.
    inputs
        .team_allowed_addon_services
        .get_mut("team-nw-1")
        .unwrap()
        .pop();

    // Unset failOnAllowlistExceptions: InsufficientEvidence with SettingNotSet + blocking key.
    inputs.parameters.fail_on_allowlist_exceptions = None;
    let unset = eval_one(&inputs, TEAM_ADDON_CONTROLS_ENFORCED.id);
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert!(
        !unset
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::UnconfirmedRoster)
    );
    assert_eq!(
        unset.blocking_settings(),
        ["Fail on add-on allowlist exceptions"]
    );

    // Explicit failOnAllowlistExceptions = Some(false): Passed with Complete coverage and no
    // SettingNotSet or blocking settings.
    inputs.parameters.fail_on_allowlist_exceptions = Some(false);
    let allowed = eval_one(&inputs, TEAM_ADDON_CONTROLS_ENFORCED.id);
    assert_eq!(allowed.outcome(), Outcome::Passed);
    assert_eq!(
        allowed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(allowed.collection().coverage.reasons().is_empty());
    assert!(allowed.blocking_settings().is_empty());
}

#[test]
fn rule_26_failed_eol_stack_omits_setting_not_set_from_deprecated_app() {
    let now = Utc::now();

    // Deprecated stack with failOnDeprecatedStack unset alone -> InsufficientEvidence +
    // SettingNotSet + ["Fail on deprecated stacks"].
    let mut inputs = northwind_passing_inputs(now);
    inputs.parameters.fail_on_deprecated_stack = None;
    inputs.apps[0].stack = Some("heroku-22".to_owned());
    let undecided = eval_one(&inputs, APPS_SUPPORTED_STACK.id);
    assert_eq!(undecided.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        undecided.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(undecided.blocking_settings(), ["Fail on deprecated stacks"]);

    // Alongside an EOL-stack app -> settles to Failed with Complete coverage, no
    // SettingNotSet, and no blocking settings.
    inputs.apps[1].stack = Some("heroku-20".to_owned());
    let failed = eval_one(&inputs, APPS_SUPPORTED_STACK.id);
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(
        failed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(failed.collection().coverage.reasons().is_empty());
    assert!(failed.blocking_settings().is_empty());
}
