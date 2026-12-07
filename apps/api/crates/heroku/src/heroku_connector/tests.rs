//! Comprehensive unit and fake-HTTP tests for the Heroku read-only connector (IAN-396).

use std::{
    collections::BTreeSet,
    io::{self, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, NaiveDate, Utc};
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, TokenSeal,
    client::{
        AccessToken, Addon, Heroku, InboundRule, InboundRuleset, SourceError, SshKey,
        TeamInvitation, TeamMember, TeamPreferences, parse_pem_certificate_validity,
        redact_drain_url, redact_endpoint_url,
    },
    collect_with_token,
    rules::{
        ADMIN_COUNT_BOUNDED, ADMINS_MFA_OR_SSO, ALL_MEMBERS_MFA_OR_SSO,
        APP_COLLABORATORS_AUTHORIZED, APPS_LOG_DRAINS_CONFIGURED_AND_ENCRYPTED,
        APPS_SUPPORTED_STACK, CATALOG, CONNECTOR_NO_STALE_SSH_KEYS,
        CONNECTOR_OAUTH_TOKENS_SCOPED_AND_ROTATED, CUSTOM_DOMAINS_TLS_ACTIVE,
        ENTERPRISE_AUDIT_ARCHIVES_RETAINED, ENTERPRISE_AUDIT_TRAIL_ACTIVE,
        ENTERPRISE_EMAIL_DOMAINS_RESTRICTED, INTERNAL_APPS_USE_INTERNAL_ROUTING, Inputs,
        KVS_PERSISTENCE_AND_HA_TIER, LEAVERS_REMOVED, MEMBERS_SSO_FEDERATED,
        POSTGRES_HIGH_AVAILABILITY_TIER, POSTGRES_PRODUCTION_TIER_ROLLBACK_CAPABLE,
        PRIVATE_SPACE_DATA_ADDONS_ISOLATED, PRIVATE_SPACE_INBOUND_RULESET_RESTRICTED,
        PRIVATE_SPACE_TLS_CIPHER_SUITE_MODERN, PRODUCTION_APPS_IN_PRIVATE_SPACE, Parameters, RULES,
        Receipt, SCOPE_PURPOSES, SNI_CERTIFICATES_VALID_AND_NOT_EXPIRING, SSO_CONFIGURED,
        STALE_TEAM_INVITATIONS, TEAM_ADDON_CONTROLS_ENFORCED, TEAM_APPS_LOCKED,
        TEAM_DEFAULT_ROLE_LEAST_PRIVILEGE, evaluate_all,
    },
    test_support::{
        DRAIN_SECRET, FakeHeroku, OAUTH_LIST_SECRET, Page, TELEMETRY_HEADER_SECRET, TOKEN,
        northwind_hr_roster, northwind_parameters, northwind_passing_inputs,
        personal_account_inputs, sample_pem_certificate,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CheckResult, CoverageReason, CoverageState, Outcome, Provider, portable},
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

    let mut ids = BTreeSet::new();
    let mut prefixes = BTreeSet::new();
    for (rule, entry) in RULES.iter().zip(CATALOG.iter()) {
        assert_eq!(entry.rule, *rule);
        assert_eq!(rule.provider, Provider::Heroku);
        assert!(rule.record_addressed);
        assert_eq!(rule.version, format!("{}@1", rule.id));
        assert!(ids.insert(rule.id), "duplicate rule id {}", rule.id);
        assert!(
            prefixes.insert(rule.check_prefix),
            "duplicate check_prefix {}",
            rule.check_prefix
        );
        assert!(!entry.resource_scope.is_empty());
        assert!(!entry.how_to_fix.is_empty());
        assert_eq!(entry.versions.len(), 1);
        assert_eq!(entry.versions[0].version, rule.version);
        for &perm in rule.permissions {
            assert!(
                matches!(perm, "identity" | "read"),
                "non-readonly scope {perm} on {}",
                rule.id
            );
        }
    }
    // Excluded by Product Owner rule (requires read-protected plaintext secret access).
    assert!(!ids.contains("heroku-config-vars-no-insecure-runtime-flags"));
    // Strictly read-only scopes listed.
    assert!(SCOPE_PURPOSES.iter().any(|(scope, _)| *scope == "identity"));
    assert!(SCOPE_PURPOSES.iter().any(|(scope, _)| *scope == "read"));
    assert!(!SCOPE_PURPOSES.iter().any(|(scope, _)| {
        matches!(
            *scope,
            "read-protected" | "global" | "write" | "write-protected"
        )
    }));
}

#[test]
fn config_loading_enforces_private_mode_oidc_and_encryption_secret() {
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

    let valid_env = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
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
        _ => None,
    };
    assert!(Config::load_with(&private_policy, true, &demo_ws, secret).is_err());

    // Valid without token file.
    let cfg = Config::load_with(&private_policy, true, &valid_env, secret)
        .unwrap()
        .unwrap();
    assert_eq!(cfg.workspace(), "northwind");
    assert!(!cfg.has_token_file());
    assert_eq!(
        cfg.secret_reference_label(),
        "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE"
    );

    // Valid with token file.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("heroku-token");
    std::fs::write(&path, format!("{TOKEN}\n")).unwrap();
    let path_str = path.display().to_string();
    let with_file = |key: &str| match key {
        "OPEN_COMPLIANCE_HEROKU_WORKSPACE" => Some("northwind".to_owned()),
        "OPEN_COMPLIANCE_HEROKU_TOKEN_FILE" => Some(path_str.clone()),
        _ => None,
    };
    let cfg_file = Config::load_with(&private_policy, true, &with_file, secret)
        .unwrap()
        .unwrap();
    assert!(cfg_file.has_token_file());
    assert_eq!(cfg_file.secret_reference_label(), path_str);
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
        }],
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
    assert!(
        res.observations()
            .iter()
            .any(|obs| obs.detail.contains("leaverGraceDays"))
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
    assert_eq!(
        eval_one(&unset, ADMIN_COUNT_BOUNDED.id).outcome(),
        Outcome::InsufficientEvidence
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
    shield_app.spaces[0].shield = true;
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
