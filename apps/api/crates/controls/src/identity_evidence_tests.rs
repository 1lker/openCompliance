//! Cross-connector tests proving Okta and Microsoft Entra ID share the nominal
//! `connector_contract::identity_evidence` types and can both be read through one
//! connector-agnostic step (as required by IAN-72).

use std::{collections::BTreeMap, path::PathBuf};

use chrono::{DateTime, TimeZone, Utc};
use serde_json::{Value, json};

use crate::{
    connector_contract::{
        CheckResult, CoverageState, Provider,
        identity_evidence::{
            self, AccountObservation, AccountOutcome, AccountStanding, Difference, DifferenceKind,
            Enforcement, Enrollment, IdentityEvidence, IdentityReceipt, Outcome, Part,
        },
    },
    entra::{
        Config as EntraConfig, Credentials as EntraCredentials,
        collect::{
            AuditLogActivityCollection as EntraAuditLogActivityCollection, Held as EntraHeld,
            Holding as EntraHolding, PrincipalKind as EntraPrincipalKind, Read as EntraRead,
            Registration as EntraRegistration, RoleDefinition as EntraRoleDefinition,
            Scope as EntraScope, SecureScoreProfiles as EntraSecureScoreProfiles,
            SharePointDomainRestrictionMode as EntraSharePointDomainRestrictionMode,
            SharePointSharingCapability as EntraSharePointSharingCapability,
            SharePointTenantSettings as EntraSharePointTenantSettings, Snapshot as EntraSnapshot,
            User as EntraUser,
        },
        rules as entra_rules,
    },
    okta_connector::rules as okta_rules,
};

const ENTRA_TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const ENTRA_CLIENT: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const PRIVILEGED_ROLE_ADMIN: &str = "e8611ab8-c189-46e8-94e1-60213ab1f814";

const OKTA_PRIYA: &str = "00upriya0shah0000001";
const OKTA_AIKO: &str = "00uaiko0tanaka000002";
const OKTA_SAM: &str = "00usam0carter0000003";
const OKTA_NORA: &str = "00unora0kim000000004";
const OKTA_OMAR: &str = "00uomar0patel0000005";

const ENTRA_PRIYA: &str = "0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01";
const ENTRA_AIKO: &str = "0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02";
const ENTRA_SAM: &str = "0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03";
const ENTRA_NORA: &str = "0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04";
const ENTRA_OMAR: &str = "0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05";
const ENTRA_GUEST_SELECTED: &str = "0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06";
const ENTRA_GUEST_HOLDER: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
const ENTRA_SP: &str = "0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08";

const EVERYONE: &str = "00geveryone000000001";
const CHAIN_ADMINS: &str = "00gchainadmins000002";
const SUPPORT_ADMINS: &str = "00gsupportadmins0003";

/// Connector-agnostic reader helper used across every assertion below.
fn read_shared(source: &impl IdentityEvidence) -> IdentityReceipt {
    identity_evidence::read(source)
}

#[derive(Debug, PartialEq, Eq)]
struct AccountShape {
    standing: AccountStanding,
    active: Option<bool>,
    enrollment: Option<Enrollment>,
    enforcement: Option<Enforcement>,
    outcome: AccountOutcome,
}

fn shape_of(account: &AccountObservation) -> AccountShape {
    AccountShape {
        standing: account.standing,
        active: account.active,
        enrollment: account.enrollment,
        enforcement: account.enforcement,
        outcome: account.outcome,
    }
}

fn started_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 11, 59, 0).unwrap()
}

fn observed_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn entra_read_ok<T>(value: T) -> EntraRead<T> {
    EntraRead {
        value: Ok(value),
        observed_at: observed_at(),
    }
}

fn entra_config(accounts: &[&str]) -> EntraConfig {
    let mut accounts: Vec<String> = accounts.iter().map(|id| (*id).to_owned()).collect();
    accounts.sort();
    EntraConfig::fixture(
        "northwind".to_owned(),
        ENTRA_TENANT.to_owned(),
        accounts,
        EntraCredentials::ClientSecret {
            client_id: ENTRA_CLIENT.to_owned(),
            file: PathBuf::from("/nonexistent/entra-cross-connector-secret"),
        },
    )
}

fn entra_roles_map() -> BTreeMap<String, EntraRoleDefinition> {
    let mut roles = BTreeMap::new();
    roles.insert(
        GLOBAL_ADMIN.to_owned(),
        EntraRoleDefinition {
            name: "Global Administrator".to_owned(),
            template_id: GLOBAL_ADMIN.to_owned(),
        },
    );
    roles.insert(
        PRIVILEGED_ROLE_ADMIN.to_owned(),
        EntraRoleDefinition {
            name: "Privileged Role Administrator".to_owned(),
            template_id: PRIVILEGED_ROLE_ADMIN.to_owned(),
        },
    );
    roles
}

fn entra_admin_policy() -> Value {
    json!({
        "id": "b1e3c5a7-0000-4000-8000-000000000001",
        "displayName": "Require MFA for administrators",
        "state": "enabled",
        "conditions": {
            "users": {
                "includeUsers": [],
                "includeRoles": [GLOBAL_ADMIN, PRIVILEGED_ROLE_ADMIN],
                "excludeUsers": [],
                "excludeGroups": [],
                "excludeRoles": []
            },
            "applications": { "includeApplications": ["All"] },
            "clientAppTypes": ["all"]
        },
        "grantControls": { "operator": "OR", "builtInControls": ["mfa"] }
    })
}

fn entra_holding(
    principal_id: &str,
    kind: EntraPrincipalKind,
    display_name: &str,
    role_id: &str,
    held: EntraHeld,
    active: bool,
) -> EntraHolding {
    EntraHolding {
        principal_id: principal_id.to_owned(),
        kind,
        display_name: Some(display_name.to_owned()),
        role_id: role_id.to_owned(),
        held,
        scope: EntraScope::Tenant,
        active,
    }
}

fn entra_user(display_name: &str, upn: &str, enabled: bool, guest: bool) -> EntraUser {
    EntraUser {
        display_name: Some(display_name.to_owned()),
        user_principal_name: Some(upn.to_owned()),
        enabled: Some(enabled),
        guest,
    }
}

fn entra_snapshot(
    active: Vec<EntraHolding>,
    eligible: Vec<EntraHolding>,
    users: BTreeMap<String, EntraRead<Option<EntraUser>>>,
    registration: BTreeMap<String, EntraRead<Option<EntraRegistration>>>,
) -> EntraSnapshot {
    EntraSnapshot {
        tenant_id: ENTRA_TENANT.to_owned(),
        roles: entra_read_ok(entra_roles_map()),
        active: entra_read_ok(active),
        eligible: entra_read_ok(eligible),
        via_groups: entra_read_ok(Vec::new()),
        unfinished: Vec::new(),
        users,
        registration,
        security_defaults: entra_read_ok(false),
        policies: entra_read_ok(vec![entra_admin_policy()]),
        devices: entra_read_ok(Vec::new()),
        devices_unfinished: Vec::new(),
        backup_service: entra_read_ok(None),
        backup_policies: entra_read_ok(Vec::new()),
        backup_restore_sessions: entra_read_ok(Vec::new()),
        sharepoint_settings: entra_read_ok(EntraSharePointTenantSettings {
            sharing_capability: EntraSharePointSharingCapability::Disabled,
            sharing_domain_restriction_mode: Some(EntraSharePointDomainRestrictionMode::None),
            sharing_allowed_domain_list: Vec::new(),
            sharing_blocked_domain_list: Vec::new(),
            is_legacy_auth_protocols_enabled: Some(false),
            is_resharing_by_external_users_enabled: Some(false),
            is_require_accepting_user_to_match_invited_user_enabled: Some(true),
            is_unmanaged_sync_app_for_tenant_restricted: Some(true),
            idle_session_sign_out_enabled: Some(true),
        }),
        security_alerts: entra_read_ok(Vec::new()),
        security_alerts_unfinished: Vec::new(),
        secure_score: entra_read_ok(None),
        secure_score_profiles: entra_read_ok(EntraSecureScoreProfiles::default()),
        audit_log_activity: entra_read_ok(EntraAuditLogActivityCollection::default()),
        risk_detections: entra_read_ok(Vec::new()),
        risk_detections_unfinished: Vec::new(),
    }
}

fn okta_role(role_type: &str, group_id: Option<&str>) -> okta_rules::RoleGrant {
    okta_rules::RoleGrant {
        role_type: role_type.to_owned(),
        label: Some(role_type.to_owned()),
        group_id: group_id.map(str::to_owned),
    }
}

fn okta_policy(rules: Vec<okta_rules::PolicyRule>) -> okta_rules::AdminConsolePolicy {
    okta_rules::AdminConsolePolicy {
        policy_id: "rstconsole1".to_owned(),
        policy_name: "Okta Admin Console".to_owned(),
        app_id: "0oaconsole".to_owned(),
        rules,
    }
}

fn okta_2fa_rule() -> okta_rules::PolicyRule {
    okta_rules::PolicyRule {
        id: "ruladmins".to_owned(),
        name: "Administrators".to_owned(),
        status: "ACTIVE".to_owned(),
        priority: Some(1),
        access: Some("ALLOW".to_owned()),
        verification_type: Some("ASSURANCE".to_owned()),
        factor_mode: Some("2FA".to_owned()),
        users_include: Vec::new(),
        users_exclude: Vec::new(),
        groups_include: Vec::new(),
        groups_exclude: Vec::new(),
    }
}

fn okta_chain_rule() -> okta_rules::PolicyRule {
    okta_rules::PolicyRule {
        id: "rulchain".to_owned(),
        name: "Method chain admins".to_owned(),
        status: "ACTIVE".to_owned(),
        priority: Some(0),
        access: Some("ALLOW".to_owned()),
        verification_type: Some("AUTH_METHOD_CHAIN".to_owned()),
        factor_mode: None,
        users_include: Vec::new(),
        users_exclude: Vec::new(),
        groups_include: vec![CHAIN_ADMINS.to_owned()],
        groups_exclude: Vec::new(),
    }
}

fn okta_mixed_receipt() -> okta_rules::Receipt {
    okta_rules::Receipt::new(okta_rules::Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![
            OKTA_PRIYA.to_owned(),
            OKTA_AIKO.to_owned(),
            OKTA_SAM.to_owned(),
        ],
        exclusions: Vec::new(),
        missing_scopes: Vec::new(),
        engine: Some(okta_rules::Engine::IdentityEngine),
        administrators: Some(vec![
            okta_rules::Administrator {
                user_id: OKTA_PRIYA.to_owned(),
                roles: vec![okta_role("SUPER_ADMIN", None)],
            },
            okta_rules::Administrator {
                user_id: OKTA_AIKO.to_owned(),
                roles: vec![okta_role("APP_ADMIN", None)],
            },
            okta_rules::Administrator {
                user_id: OKTA_SAM.to_owned(),
                roles: vec![okta_role("HELPDESK_ADMIN", None)],
            },
            okta_rules::Administrator {
                user_id: OKTA_NORA.to_owned(),
                roles: vec![okta_role("ORG_ADMIN", None)],
            },
        ]),
        discovery_error: None,
        accounts: vec![
            okta_rules::Account {
                user_id: OKTA_PRIYA.to_owned(),
                login: Some("priya.shah@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![okta_rules::Factor {
                    factor_type: "push".to_owned(),
                    status: "ACTIVE".to_owned(),
                }],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
            okta_rules::Account {
                user_id: OKTA_AIKO.to_owned(),
                login: Some("aiko.tanaka@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: Vec::new(),
                authenticator_enrollments: Some(Vec::new()),
                group_ids: vec![EVERYONE.to_owned()],
            },
            okta_rules::Account {
                user_id: OKTA_SAM.to_owned(),
                login: Some("sam.carter@northwind.example".to_owned()),
                status: "DEPROVISIONED".to_owned(),
                factors: vec![okta_rules::Factor {
                    factor_type: "push".to_owned(),
                    status: "ACTIVE".to_owned(),
                }],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
            okta_rules::Account {
                user_id: OKTA_NORA.to_owned(),
                login: Some("nora.kim@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![okta_rules::Factor {
                    factor_type: "push".to_owned(),
                    status: "ACTIVE".to_owned(),
                }],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
        ],
        accounts_error: None,
        policy: Some(okta_policy(vec![okta_2fa_rule()])),
        policy_error: None,
    })
}

fn entra_mixed_result() -> (CheckResult, entra_rules::Evidence) {
    let config = entra_config(&[ENTRA_PRIYA, ENTRA_AIKO, ENTRA_SAM]);
    let mut users = BTreeMap::new();
    users.insert(
        ENTRA_PRIYA.to_owned(),
        entra_read_ok(Some(entra_user(
            "Priya Shah",
            "priya.shah@northwind.example",
            true,
            false,
        ))),
    );
    users.insert(
        ENTRA_AIKO.to_owned(),
        entra_read_ok(Some(entra_user(
            "Aiko Tanaka",
            "aiko.tanaka@northwind.example",
            true,
            false,
        ))),
    );
    users.insert(
        ENTRA_SAM.to_owned(),
        entra_read_ok(Some(entra_user(
            "Sam Carter",
            "sam.carter@northwind.example",
            false,
            false,
        ))),
    );
    users.insert(
        ENTRA_NORA.to_owned(),
        entra_read_ok(Some(entra_user(
            "Nora Kim",
            "nora.kim@northwind.example",
            true,
            false,
        ))),
    );

    let mut registration = BTreeMap::new();
    registration.insert(
        ENTRA_PRIYA.to_owned(),
        entra_read_ok(Some(EntraRegistration {
            registered: true,
            capable: true,
            methods: vec!["microsoftAuthenticatorPush".to_owned()],
        })),
    );
    registration.insert(
        ENTRA_AIKO.to_owned(),
        entra_read_ok(Some(EntraRegistration {
            registered: true,
            capable: false,
            methods: vec!["email".to_owned()],
        })),
    );
    registration.insert(ENTRA_SAM.to_owned(), entra_read_ok(None));

    let snapshot = entra_snapshot(
        vec![
            entra_holding(
                ENTRA_PRIYA,
                EntraPrincipalKind::User,
                "Priya Shah",
                GLOBAL_ADMIN,
                EntraHeld::Active,
                true,
            ),
            entra_holding(
                ENTRA_AIKO,
                EntraPrincipalKind::User,
                "Aiko Tanaka",
                GLOBAL_ADMIN,
                EntraHeld::Active,
                true,
            ),
            entra_holding(
                ENTRA_SAM,
                EntraPrincipalKind::User,
                "Sam Carter",
                GLOBAL_ADMIN,
                EntraHeld::Active,
                true,
            ),
            entra_holding(
                ENTRA_NORA,
                EntraPrincipalKind::User,
                "Nora Kim",
                PRIVILEGED_ROLE_ADMIN,
                EntraHeld::Active,
                true,
            ),
        ],
        Vec::new(),
        users,
        registration,
    );
    entra_rules::result(&snapshot, &config, started_at(), observed_at())
}

#[test]
fn okta_and_entra_share_nominal_identity_evidence_types() {
    fn accept_part(part: Part) -> Part {
        part
    }
    fn accept_outcome(outcome: Outcome) -> Outcome {
        outcome
    }
    fn accept_account_outcome(outcome: AccountOutcome) -> AccountOutcome {
        outcome
    }
    fn accept_differences(differences: &[Difference]) -> &[Difference] {
        differences
    }

    let okta_receipt = okta_mixed_receipt();
    let (_entra_check, entra_evidence) = entra_mixed_result();

    let expected_enrollment = Part {
        satisfied: 1,
        total: 2,
    };
    let expected_enforcement = Part {
        satisfied: 2,
        total: 2,
    };

    assert_eq!(
        accept_part(okta_receipt.assessment.enrollment),
        expected_enrollment
    );
    assert_eq!(accept_part(entra_evidence.capability), expected_enrollment);
    assert_eq!(
        accept_part(okta_receipt.assessment.enforcement),
        expected_enforcement
    );
    assert_eq!(
        accept_part(entra_evidence.enforcement),
        expected_enforcement
    );
    assert_eq!(
        accept_outcome(okta_receipt.assessment.outcome),
        Outcome::Failed
    );
    assert_eq!(
        accept_differences(&okta_receipt.assessment.differences),
        &[Difference {
            user_id: OKTA_NORA.to_owned(),
            kind: DifferenceKind::Unexpected,
        }]
    );
    assert_eq!(
        accept_account_outcome(entra_evidence.accounts[0].outcome),
        AccountOutcome::Passed
    );
}

#[test]
fn same_account_outcomes_read_identically_from_okta_and_entra_without_connector_step() {
    // 1. Mixed run: 1 passing, 1 failing (not enrolled/capable), 1 inactive, 1 unexpected.
    let okta_mixed = okta_mixed_receipt();
    let entra_mixed = entra_mixed_result();

    let okta_shared = read_shared(&okta_mixed);
    let entra_shared = read_shared(&entra_mixed);

    assert_eq!(okta_shared.provider, Provider::Okta);
    assert_eq!(entra_shared.provider, Provider::Entra);
    assert_eq!(okta_shared.outcome, Outcome::Failed);
    assert_eq!(entra_shared.outcome, Outcome::Failed);
    assert_eq!(
        okta_shared.enrollment,
        Part {
            satisfied: 1,
            total: 2,
        }
    );
    assert_eq!(okta_shared.enrollment, entra_shared.enrollment);
    assert_eq!(
        okta_shared.enforcement,
        Part {
            satisfied: 2,
            total: 2,
        }
    );
    assert_eq!(okta_shared.enforcement, entra_shared.enforcement);

    for (okta_id, entra_id, expected) in [
        (
            OKTA_PRIYA,
            ENTRA_PRIYA,
            AccountShape {
                standing: AccountStanding::Evaluated,
                active: Some(true),
                enrollment: Some(Enrollment::Enrolled),
                enforcement: Some(Enforcement::Enforced),
                outcome: AccountOutcome::Passed,
            },
        ),
        (
            OKTA_AIKO,
            ENTRA_AIKO,
            AccountShape {
                standing: AccountStanding::Evaluated,
                active: Some(true),
                enrollment: Some(Enrollment::NotEnrolled),
                enforcement: Some(Enforcement::Enforced),
                outcome: AccountOutcome::Failed,
            },
        ),
        (
            OKTA_SAM,
            ENTRA_SAM,
            AccountShape {
                standing: AccountStanding::Inactive,
                active: Some(false),
                enrollment: None,
                enforcement: None,
                outcome: AccountOutcome::Excluded,
            },
        ),
    ] {
        let okta_account = okta_shared.account(okta_id).unwrap();
        let entra_account = entra_shared.account(entra_id).unwrap();
        assert_eq!(shape_of(okta_account), expected);
        assert_eq!(shape_of(entra_account), expected);
    }

    let okta_unexpected = okta_shared.account(OKTA_NORA).unwrap();
    let entra_unexpected = entra_shared.account(ENTRA_NORA).unwrap();
    assert_eq!(okta_unexpected.standing, AccountStanding::OutsideRoster);
    assert_eq!(entra_unexpected.standing, AccountStanding::OutsideRoster);
    assert_eq!(okta_unexpected.enrollment, None);
    assert_eq!(entra_unexpected.enrollment, None);
    assert_eq!(okta_unexpected.enforcement, None);
    assert_eq!(entra_unexpected.enforcement, None);
    assert_eq!(okta_unexpected.outcome, AccountOutcome::Excluded);
    assert_eq!(entra_unexpected.outcome, AccountOutcome::Excluded);
    assert_eq!(okta_unexpected.active, Some(true));
    assert_eq!(entra_unexpected.active, None);
    assert_eq!(
        okta_shared.differences,
        vec![Difference {
            user_id: OKTA_NORA.to_owned(),
            kind: DifferenceKind::Unexpected,
        }]
    );
    assert_eq!(
        entra_shared.differences,
        vec![Difference {
            user_id: ENTRA_NORA.to_owned(),
            kind: DifferenceKind::Unexpected,
        }]
    );

    // JSON round-trip of IdentityReceipt for both providers.
    for receipt in [&okta_shared, &entra_shared] {
        let raw = serde_json::to_string(receipt).unwrap();
        let decoded: IdentityReceipt = serde_json::from_str(&raw).unwrap();
        assert_eq!(&decoded, receipt);
    }

    // 2. Complete passing run through both connectors.
    let okta_pass = okta_rules::Receipt::new(okta_rules::Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![OKTA_PRIYA.to_owned()],
        exclusions: Vec::new(),
        missing_scopes: Vec::new(),
        engine: Some(okta_rules::Engine::IdentityEngine),
        administrators: Some(vec![okta_rules::Administrator {
            user_id: OKTA_PRIYA.to_owned(),
            roles: vec![okta_role("SUPER_ADMIN", None)],
        }]),
        discovery_error: None,
        accounts: vec![okta_rules::Account {
            user_id: OKTA_PRIYA.to_owned(),
            login: Some("priya.shah@northwind.example".to_owned()),
            status: "ACTIVE".to_owned(),
            factors: vec![okta_rules::Factor {
                factor_type: "push".to_owned(),
                status: "ACTIVE".to_owned(),
            }],
            authenticator_enrollments: None,
            group_ids: vec![EVERYONE.to_owned()],
        }],
        accounts_error: None,
        policy: Some(okta_policy(vec![okta_2fa_rule()])),
        policy_error: None,
    });
    let entra_pass = {
        let config = entra_config(&[ENTRA_PRIYA]);
        let mut users = BTreeMap::new();
        users.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Priya Shah",
                "priya.shah@northwind.example",
                true,
                false,
            ))),
        );
        let mut registration = BTreeMap::new();
        registration.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned()],
            })),
        );
        let snapshot = entra_snapshot(
            vec![entra_holding(
                ENTRA_PRIYA,
                EntraPrincipalKind::User,
                "Priya Shah",
                GLOBAL_ADMIN,
                EntraHeld::Active,
                true,
            )],
            Vec::new(),
            users,
            registration,
        );
        entra_rules::result(&snapshot, &config, started_at(), observed_at())
    };
    for (shared, account_id) in [
        (read_shared(&okta_pass), OKTA_PRIYA),
        (read_shared(&entra_pass), ENTRA_PRIYA),
    ] {
        assert!(shared.is_complete());
        assert_eq!(shared.coverage, CoverageState::Complete);
        assert_eq!(shared.outcome, Outcome::Passed);
        assert!(shared.enrollment.passed());
        assert!(shared.enforcement.passed());
        assert!(shared.differences.is_empty());
        let account = shared.account(account_id).unwrap();
        assert_eq!(account.outcome, AccountOutcome::Passed);
        assert_eq!(account.standing, AccountStanding::Evaluated);
        assert_eq!(account.enrollment, Some(Enrollment::Enrolled));
        assert_eq!(account.enforcement, Some(Enforcement::Enforced));
    }

    // 3. Insufficient-evidence run (undetermined enforcement) through both connectors.
    let okta_undetermined = okta_rules::Receipt::new(okta_rules::Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![OKTA_PRIYA.to_owned()],
        exclusions: Vec::new(),
        missing_scopes: Vec::new(),
        engine: Some(okta_rules::Engine::IdentityEngine),
        administrators: Some(vec![okta_rules::Administrator {
            user_id: OKTA_PRIYA.to_owned(),
            roles: vec![okta_role("SUPER_ADMIN", None)],
        }]),
        discovery_error: None,
        accounts: vec![okta_rules::Account {
            user_id: OKTA_PRIYA.to_owned(),
            login: Some("priya.shah@northwind.example".to_owned()),
            status: "ACTIVE".to_owned(),
            factors: vec![okta_rules::Factor {
                factor_type: "push".to_owned(),
                status: "ACTIVE".to_owned(),
            }],
            authenticator_enrollments: None,
            group_ids: vec![EVERYONE.to_owned(), CHAIN_ADMINS.to_owned()],
        }],
        accounts_error: None,
        policy: Some(okta_policy(vec![okta_chain_rule(), okta_2fa_rule()])),
        policy_error: None,
    });
    let entra_undetermined = {
        let config = entra_config(&[ENTRA_PRIYA]);
        let mut users = BTreeMap::new();
        users.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Priya Shah",
                "priya.shah@northwind.example",
                true,
                false,
            ))),
        );
        let mut registration = BTreeMap::new();
        registration.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned()],
            })),
        );
        let snapshot = entra_snapshot(
            Vec::new(),
            vec![entra_holding(
                ENTRA_PRIYA,
                EntraPrincipalKind::User,
                "Priya Shah",
                PRIVILEGED_ROLE_ADMIN,
                EntraHeld::Eligible,
                false,
            )],
            users,
            registration,
        );
        entra_rules::result(&snapshot, &config, started_at(), observed_at())
    };
    for (shared, account_id) in [
        (read_shared(&okta_undetermined), OKTA_PRIYA),
        (read_shared(&entra_undetermined), ENTRA_PRIYA),
    ] {
        assert_eq!(shared.outcome, Outcome::InsufficientEvidence);
        let account = shared.account(account_id).unwrap();
        assert_eq!(account.standing, AccountStanding::Evaluated);
        assert_eq!(account.enrollment, Some(Enrollment::Enrolled));
        assert_eq!(account.enforcement, Some(Enforcement::Undetermined));
        assert_eq!(account.outcome, AccountOutcome::InsufficientEvidence);
    }

    // 4. Removed-admin difference through both connectors.
    let okta_removed = okta_rules::Receipt::new(okta_rules::Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![OKTA_PRIYA.to_owned(), OKTA_OMAR.to_owned()],
        exclusions: Vec::new(),
        missing_scopes: Vec::new(),
        engine: Some(okta_rules::Engine::IdentityEngine),
        administrators: Some(vec![okta_rules::Administrator {
            user_id: OKTA_PRIYA.to_owned(),
            roles: vec![okta_role("SUPER_ADMIN", None)],
        }]),
        discovery_error: None,
        accounts: vec![okta_rules::Account {
            user_id: OKTA_PRIYA.to_owned(),
            login: Some("priya.shah@northwind.example".to_owned()),
            status: "ACTIVE".to_owned(),
            factors: vec![okta_rules::Factor {
                factor_type: "push".to_owned(),
                status: "ACTIVE".to_owned(),
            }],
            authenticator_enrollments: None,
            group_ids: vec![EVERYONE.to_owned()],
        }],
        accounts_error: None,
        policy: Some(okta_policy(vec![okta_2fa_rule()])),
        policy_error: None,
    });
    let entra_removed = {
        let config = entra_config(&[ENTRA_PRIYA, ENTRA_OMAR]);
        let mut users = BTreeMap::new();
        users.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Priya Shah",
                "priya.shah@northwind.example",
                true,
                false,
            ))),
        );
        users.insert(
            ENTRA_OMAR.to_owned(),
            entra_read_ok(Some(entra_user(
                "Omar Patel",
                "omar.patel@northwind.example",
                true,
                false,
            ))),
        );
        let mut registration = BTreeMap::new();
        registration.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned()],
            })),
        );
        registration.insert(
            ENTRA_OMAR.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned()],
            })),
        );
        let snapshot = entra_snapshot(
            vec![entra_holding(
                ENTRA_PRIYA,
                EntraPrincipalKind::User,
                "Priya Shah",
                GLOBAL_ADMIN,
                EntraHeld::Active,
                true,
            )],
            Vec::new(),
            users,
            registration,
        );
        entra_rules::result(&snapshot, &config, started_at(), observed_at())
    };
    let okta_removed_shared = read_shared(&okta_removed);
    let entra_removed_shared = read_shared(&entra_removed);
    assert_eq!(
        okta_removed_shared.differences,
        vec![Difference {
            user_id: OKTA_OMAR.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );
    assert_eq!(
        entra_removed_shared.differences,
        vec![Difference {
            user_id: ENTRA_OMAR.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );
    assert_eq!(
        okta_removed_shared.account(OKTA_OMAR).unwrap().standing,
        AccountStanding::Unread
    );
    assert_eq!(
        entra_removed_shared.account(ENTRA_OMAR).unwrap().standing,
        AccountStanding::Excluded
    );

    // 5. Entra other_holders standing separation + StoredReceipt parity with (CheckResult, Evidence).
    let entra_holders = {
        let config = entra_config(&[ENTRA_PRIYA, ENTRA_GUEST_SELECTED]);
        let mut users = BTreeMap::new();
        users.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Priya Shah",
                "priya.shah@northwind.example",
                true,
                false,
            ))),
        );
        users.insert(
            ENTRA_NORA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Nora Kim",
                "nora.kim@northwind.example",
                true,
                false,
            ))),
        );
        users.insert(
            ENTRA_GUEST_SELECTED.to_owned(),
            entra_read_ok(Some(entra_user(
                "Selected Guest",
                "selected.guest@partner.example",
                true,
                true,
            ))),
        );
        users.insert(
            ENTRA_GUEST_HOLDER.to_owned(),
            entra_read_ok(Some(entra_user(
                "Role Guest",
                "role.guest@partner.example",
                true,
                true,
            ))),
        );
        let mut registration = BTreeMap::new();
        registration.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned()],
            })),
        );
        let snapshot = entra_snapshot(
            vec![
                entra_holding(
                    ENTRA_PRIYA,
                    EntraPrincipalKind::User,
                    "Priya Shah",
                    GLOBAL_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
                entra_holding(
                    ENTRA_NORA,
                    EntraPrincipalKind::User,
                    "Nora Kim",
                    PRIVILEGED_ROLE_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
                entra_holding(
                    ENTRA_GUEST_HOLDER,
                    EntraPrincipalKind::User,
                    "Role Guest",
                    PRIVILEGED_ROLE_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
                entra_holding(
                    ENTRA_SP,
                    EntraPrincipalKind::ServicePrincipal,
                    "Northwind deploy",
                    GLOBAL_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
            ],
            Vec::new(),
            users,
            registration,
        );
        entra_rules::result(&snapshot, &config, started_at(), observed_at())
    };
    let holders_from_owned = read_shared(&entra_holders);
    let holders_from_refs = read_shared(&(&entra_holders.0, &entra_holders.1));
    let collection = entra_holders.0.collection();
    let stored = entra_rules::StoredReceipt {
        target_id: &collection.target.id,
        rule_version: collection.rule.version,
        observed_at: collection.run.as_of,
        outcome: Outcome::from_contract(entra_holders.0.outcome()),
        coverage: collection.coverage.state(),
        coverage_reasons: collection.coverage.reasons(),
        evidence: &entra_holders.1,
    };
    let holders_from_stored = read_shared(&stored);
    assert_eq!(holders_from_owned, holders_from_refs);
    assert_eq!(holders_from_owned, holders_from_stored);
    assert_eq!(
        holders_from_owned.account(ENTRA_NORA).unwrap().standing,
        AccountStanding::OutsideRoster
    );
    for excluded_id in [ENTRA_GUEST_SELECTED, ENTRA_GUEST_HOLDER, ENTRA_SP] {
        let holder = holders_from_owned.account(excluded_id).unwrap();
        assert_eq!(holder.standing, AccountStanding::Excluded);
        assert_eq!(holder.outcome, AccountOutcome::Excluded);
    }
    assert_eq!(
        holders_from_owned.differences,
        vec![
            Difference {
                user_id: ENTRA_NORA.to_owned(),
                kind: DifferenceKind::Unexpected,
            },
            Difference {
                user_id: ENTRA_GUEST_SELECTED.to_owned(),
                kind: DifferenceKind::Removed,
            },
        ]
    );

    // 6. Okta phone-only Identity Engine enrollment + sorted/deduplicated roles on both connectors.
    let okta_phone = okta_rules::Receipt::new(okta_rules::Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![OKTA_PRIYA.to_owned()],
        exclusions: Vec::new(),
        missing_scopes: Vec::new(),
        engine: Some(okta_rules::Engine::IdentityEngine),
        administrators: Some(vec![okta_rules::Administrator {
            user_id: OKTA_PRIYA.to_owned(),
            roles: vec![
                okta_role("USER_ADMIN", None),
                okta_role("APP_ADMIN", None),
                okta_role("USER_ADMIN", Some(SUPPORT_ADMINS)),
            ],
        }]),
        discovery_error: None,
        accounts: vec![okta_rules::Account {
            user_id: OKTA_PRIYA.to_owned(),
            login: Some("priya.shah@northwind.example".to_owned()),
            status: "ACTIVE".to_owned(),
            factors: Vec::new(),
            authenticator_enrollments: Some(vec![okta_rules::AuthenticatorEnrollment {
                authenticator_type: "phone".to_owned(),
                key: Some("phone_number".to_owned()),
                status: "ACTIVE".to_owned(),
            }]),
            group_ids: vec![EVERYONE.to_owned()],
        }],
        accounts_error: None,
        policy: Some(okta_policy(vec![okta_2fa_rule()])),
        policy_error: None,
    });
    let okta_phone_shared = read_shared(&okta_phone);
    let okta_phone_account = okta_phone_shared.account(OKTA_PRIYA).unwrap();
    assert_eq!(okta_phone_account.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(okta_phone_account.mfa_methods, vec!["phone".to_owned()]);
    assert_eq!(
        okta_phone_account.roles,
        vec!["APP_ADMIN".to_owned(), "USER_ADMIN".to_owned()]
    );

    let entra_dedup = {
        let config = entra_config(&[ENTRA_PRIYA]);
        let mut users = BTreeMap::new();
        users.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(entra_user(
                "Priya Shah",
                "priya.shah@northwind.example",
                true,
                false,
            ))),
        );
        let mut registration = BTreeMap::new();
        registration.insert(
            ENTRA_PRIYA.to_owned(),
            entra_read_ok(Some(EntraRegistration {
                registered: true,
                capable: true,
                methods: vec!["fido2".to_owned(), "email".to_owned(), "fido2".to_owned()],
            })),
        );
        let snapshot = entra_snapshot(
            vec![
                entra_holding(
                    ENTRA_PRIYA,
                    EntraPrincipalKind::User,
                    "Priya Shah",
                    PRIVILEGED_ROLE_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
                entra_holding(
                    ENTRA_PRIYA,
                    EntraPrincipalKind::User,
                    "Priya Shah",
                    GLOBAL_ADMIN,
                    EntraHeld::Active,
                    true,
                ),
            ],
            vec![entra_holding(
                ENTRA_PRIYA,
                EntraPrincipalKind::User,
                "Priya Shah",
                GLOBAL_ADMIN,
                EntraHeld::Eligible,
                false,
            )],
            users,
            registration,
        );
        entra_rules::result(&snapshot, &config, started_at(), observed_at())
    };
    let entra_dedup_shared = read_shared(&entra_dedup);
    let entra_dedup_account = entra_dedup_shared.account(ENTRA_PRIYA).unwrap();
    assert_eq!(
        entra_dedup_account.roles,
        vec![
            "Global Administrator".to_owned(),
            "Privileged Role Administrator".to_owned(),
        ]
    );
    assert_eq!(
        entra_dedup_account.mfa_methods,
        vec!["email".to_owned(), "fido2".to_owned()]
    );
}
