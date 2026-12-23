//! Pre-refactor byte-for-byte serialisation pins for Microsoft Entra ID stored evidence, portable
//! check exports and operator API responses. Every fixture uses fixed timestamps with no network
//! or randomness.

use std::{collections::BTreeMap, path::PathBuf};

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;

use super::super::{
    Config, Credentials,
    auth::AuthError,
    collect::{
        AuditLogActivityCollection, Held, Holding, PrincipalKind, Read, Registration,
        RoleDefinition, Scope, SecureScoreProfiles, SharePointDomainRestrictionMode,
        SharePointSharingCapability, SharePointTenantSettings, Snapshot, User,
    },
    roster,
    rules::{self, EssentialEightSettings, IdentityProtectionSettings, M365Settings, ReadState},
    run,
    source::SourceError,
};
use crate::connector_contract::{
    CoverageReason, CoverageState, Outcome as ContractOutcome,
    identity_evidence::{Difference, DifferenceKind},
    portable,
};

const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const CLIENT_ID: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const PRIVILEGED_ROLE_ADMIN: &str = "e8611ab8-c189-46e8-94e1-60213ab1f814";

const PRIYA: &str = "0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01";
const MARCUS: &str = "0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02";
const INES: &str = "0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03";
const LENA: &str = "0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04";
const GUEST: &str = "0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05";
const AUTOMATION: &str = "0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06";
const NO_ROLE: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
const UNSELECTED: &str = "0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08";

fn started_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 11, 59, 0).unwrap()
}

fn observed_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn finished_at() -> DateTime<Utc> {
    observed_at()
}

fn read_ok<T>(value: T) -> Read<T> {
    Read {
        value: Ok(value),
        observed_at: observed_at(),
    }
}

fn member_user(name: &str, upn: &str, enabled: bool) -> User {
    User {
        display_name: Some(name.to_owned()),
        user_principal_name: Some(upn.to_owned()),
        enabled: Some(enabled),
        guest: false,
    }
}

fn fixture_config() -> Config {
    Config::fixture(
        "northwind".to_owned(),
        TENANT.to_owned(),
        vec![
            PRIYA.to_owned(),
            MARCUS.to_owned(),
            INES.to_owned(),
            LENA.to_owned(),
            NO_ROLE.to_owned(),
        ],
        Credentials::ClientSecret {
            client_id: CLIENT_ID.to_owned(),
            file: PathBuf::from("/nonexistent/entra-fixture-secret"),
        },
    )
}

fn fixture_snapshot() -> Snapshot {
    let mut roles = BTreeMap::new();
    roles.insert(
        GLOBAL_ADMIN.to_owned(),
        RoleDefinition {
            name: "Global Administrator".to_owned(),
            template_id: GLOBAL_ADMIN.to_owned(),
        },
    );
    roles.insert(
        PRIVILEGED_ROLE_ADMIN.to_owned(),
        RoleDefinition {
            name: "Privileged Role Administrator".to_owned(),
            template_id: PRIVILEGED_ROLE_ADMIN.to_owned(),
        },
    );

    let active = vec![
        Holding {
            principal_id: PRIYA.to_owned(),
            kind: PrincipalKind::User,
            display_name: Some("Priya Shah".to_owned()),
            role_id: GLOBAL_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
        Holding {
            principal_id: MARCUS.to_owned(),
            kind: PrincipalKind::User,
            display_name: Some("Marcus Lee".to_owned()),
            role_id: GLOBAL_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
        Holding {
            principal_id: INES.to_owned(),
            kind: PrincipalKind::User,
            display_name: Some("Ines Duarte".to_owned()),
            role_id: GLOBAL_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
        Holding {
            principal_id: GUEST.to_owned(),
            kind: PrincipalKind::User,
            display_name: Some("Sam Okafor".to_owned()),
            role_id: PRIVILEGED_ROLE_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
        Holding {
            principal_id: AUTOMATION.to_owned(),
            kind: PrincipalKind::ServicePrincipal,
            display_name: Some("Northwind deploy".to_owned()),
            role_id: GLOBAL_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
        Holding {
            principal_id: UNSELECTED.to_owned(),
            kind: PrincipalKind::User,
            display_name: Some("Devon Park".to_owned()),
            role_id: PRIVILEGED_ROLE_ADMIN.to_owned(),
            held: Held::Active,
            scope: Scope::Tenant,
            active: true,
        },
    ];

    let eligible = vec![Holding {
        principal_id: LENA.to_owned(),
        kind: PrincipalKind::User,
        display_name: Some("Lena Vogel".to_owned()),
        role_id: PRIVILEGED_ROLE_ADMIN.to_owned(),
        held: Held::Eligible,
        scope: Scope::Tenant,
        active: false,
    }];

    let mut users = BTreeMap::new();
    users.insert(
        PRIYA.to_owned(),
        read_ok(Some(member_user(
            "Priya Shah",
            "priya.shah@northwind.example",
            true,
        ))),
    );
    users.insert(
        MARCUS.to_owned(),
        read_ok(Some(member_user(
            "Marcus Lee",
            "marcus.lee@northwind.example",
            true,
        ))),
    );
    users.insert(
        INES.to_owned(),
        read_ok(Some(member_user(
            "Ines Duarte",
            "ines.duarte@northwind.example",
            false,
        ))),
    );
    users.insert(
        LENA.to_owned(),
        read_ok(Some(member_user(
            "Lena Vogel",
            "lena.vogel@northwind.example",
            true,
        ))),
    );
    users.insert(
        GUEST.to_owned(),
        read_ok(Some(User {
            display_name: Some("Sam Okafor".to_owned()),
            user_principal_name: Some("sam.okafor@partner.example".to_owned()),
            enabled: Some(true),
            guest: true,
        })),
    );
    users.insert(
        NO_ROLE.to_owned(),
        read_ok(Some(member_user(
            "Omar Patel",
            "omar.patel@northwind.example",
            true,
        ))),
    );
    users.insert(
        UNSELECTED.to_owned(),
        read_ok(Some(member_user(
            "Devon Park",
            "devon.park@northwind.example",
            true,
        ))),
    );

    let mut registration = BTreeMap::new();
    registration.insert(
        PRIYA.to_owned(),
        read_ok(Some(Registration {
            registered: true,
            capable: true,
            methods: vec!["microsoftAuthenticatorPush".to_owned()],
        })),
    );
    registration.insert(
        MARCUS.to_owned(),
        read_ok(Some(Registration {
            registered: true,
            capable: false,
            methods: vec!["email".to_owned()],
        })),
    );
    registration.insert(INES.to_owned(), read_ok(None));
    registration.insert(
        LENA.to_owned(),
        read_ok(Some(Registration {
            registered: true,
            capable: true,
            methods: vec!["fido2".to_owned()],
        })),
    );
    registration.insert(
        NO_ROLE.to_owned(),
        read_ok(Some(Registration {
            registered: true,
            capable: true,
            methods: vec!["fido2".to_owned()],
        })),
    );

    let policy = json!({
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
    });

    Snapshot {
        tenant_id: TENANT.to_owned(),
        roles: read_ok(roles),
        active: read_ok(active),
        eligible: read_ok(eligible),
        via_groups: read_ok(Vec::new()),
        eligible_via_groups: read_ok(Vec::new()),
        unfinished: Vec::new(),
        users,
        registration,
        security_defaults: read_ok(false),
        policies: read_ok(vec![policy]),
        devices: read_ok(Vec::new()),
        devices_unfinished: Vec::new(),
        backup_service: read_ok(None),
        backup_policies: read_ok(Vec::new()),
        backup_restore_sessions: read_ok(Vec::new()),
        sharepoint_settings: read_ok(SharePointTenantSettings {
            sharing_capability: SharePointSharingCapability::Disabled,
            sharing_domain_restriction_mode: Some(SharePointDomainRestrictionMode::None),
            sharing_allowed_domain_list: Vec::new(),
            sharing_blocked_domain_list: Vec::new(),
            is_legacy_auth_protocols_enabled: Some(false),
            is_resharing_by_external_users_enabled: Some(false),
            is_require_accepting_user_to_match_invited_user_enabled: Some(true),
            is_unmanaged_sync_app_for_tenant_restricted: Some(true),
            idle_session_sign_out_enabled: Some(true),
        }),
        security_alerts: read_ok(Vec::new()),
        security_alerts_unfinished: Vec::new(),
        secure_score: read_ok(None),
        secure_score_profiles: read_ok(SecureScoreProfiles::default()),
        audit_log_activity: read_ok(AuditLogActivityCollection::default()),
        risk_detections: read_ok(Vec::new()),
        risk_detections_unfinished: Vec::new(),
    }
}

#[test]
fn empty_roster_connected_and_unread_runs_replay_offline_and_never_claim_registration_was_read() {
    let base = fixture_config();
    let config = Config::fixture(base.workspace, base.tenant_id, Vec::new(), base.credentials);
    let mut snapshot = fixture_snapshot();
    snapshot.registration.clear();
    let empty = roster::Decisions::default();

    // Connected run with an empty confirmed roster: requested_scope leads with tenant_id,
    // offline replay succeeds, and registration-details says it was not requested.
    let (check, evidence) =
        rules::result_with_roster(&snapshot, &config, &empty, started_at(), finished_at());
    assert_eq!(
        check.collection().run.requested_scope,
        vec![TENANT.to_owned()]
    );
    assert_eq!(check.outcome(), ContractOutcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert!(evidence.differences.contains(&Difference {
        user_id: PRIYA.to_owned(),
        kind: DifferenceKind::Unexpected,
    }));
    let registration_fact = check
        .observations()
        .iter()
        .find(|fact| fact.key == "registration-details")
        .unwrap();
    assert_eq!(
        registration_fact.detail,
        "Not requested: no accounts in the roster."
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let verification = bundle.replay([rules::RULE]).unwrap();
    assert_eq!(verification.outcome, ContractOutcome::InsufficientEvidence);

    // Unread run (token refused) with an empty confirmed roster: registration_details is Unread
    // and the observation explains no token was obtained rather than claiming "Read".
    let unread = run::unread_all_rules_with_roster(
        &config,
        &empty,
        &EssentialEightSettings::defaults(),
        &M365Settings::defaults(),
        &IdentityProtectionSettings::defaults(),
        AuthError::Refused,
    );
    // Every test of the run names the refused credential, never an outage or a missing permission.
    for check in std::iter::once(&unread.primary.0).chain(&unread.additional) {
        let collection = check.collection();
        let reasons = collection.coverage.reasons();
        assert!(
            reasons.contains(&CoverageReason::CredentialRefused)
                && !reasons.contains(&CoverageReason::SourceUnavailable)
                && !reasons.contains(&CoverageReason::MissingPermission),
            "{}: {reasons:?}",
            collection.rule.id
        );
    }
    let (unread_check, unread_evidence) = unread.primary;
    assert_eq!(unread_evidence.registration_details, ReadState::Unread);
    assert_eq!(
        unread_check.collection().coverage.state(),
        CoverageState::Unknown
    );
    let unread_reg_fact = unread_check
        .observations()
        .iter()
        .find(|fact| fact.key == "registration-details")
        .unwrap();
    assert_ne!(unread_reg_fact.detail, "Read");
    assert!(
        unread_reg_fact.detail.contains("no token"),
        "{}",
        unread_reg_fact.detail
    );
    assert!(!unread_reg_fact.detail.contains(rules::AUDIT_LOG));
    assert!(!unread_reg_fact.detail.contains(rules::REGISTRATION_LICENCE));
    let unread_bundle = portable::export("northwind", &unread_check).unwrap();
    let unread_verified = unread_bundle.replay([rules::RULE]).unwrap();
    assert_eq!(
        unread_verified.outcome,
        ContractOutcome::InsufficientEvidence
    );
}

#[test]
fn empty_roster_all_refused_run_never_blames_audit_log_or_claims_read() {
    fn refused<T>() -> Read<T> {
        Read {
            value: Err(SourceError::Refused),
            observed_at: observed_at(),
        }
    }

    let base = fixture_config();
    let config = Config::fixture(base.workspace, base.tenant_id, Vec::new(), base.credentials);
    let mut snapshot = fixture_snapshot();
    snapshot.roles = refused();
    snapshot.active = refused();
    snapshot.eligible = refused();
    snapshot.via_groups = refused();
    snapshot.eligible_via_groups = refused();
    snapshot.unfinished.clear();
    snapshot.users.clear();
    snapshot.registration.clear();
    snapshot.security_defaults = refused();
    snapshot.policies = refused();

    let empty = roster::Decisions::default();
    let (check, evidence) =
        rules::result_with_roster(&snapshot, &config, &empty, started_at(), finished_at());
    assert_eq!(evidence.registration_details, ReadState::Unread);
    assert_eq!(check.collection().coverage.state(), CoverageState::Unknown);
    let reg_fact = check
        .observations()
        .iter()
        .find(|fact| fact.key == "registration-details")
        .unwrap();
    assert_ne!(reg_fact.detail, "Read");
    assert!(!reg_fact.detail.contains(rules::AUDIT_LOG));
    assert!(!reg_fact.detail.contains(rules::REGISTRATION_LICENCE));
    assert_eq!(reg_fact.detail, "Not requested: no accounts in the roster.");
    let verified = portable::export("northwind", &check)
        .unwrap()
        .replay([rules::RULE])
        .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::InsufficientEvidence);
}
