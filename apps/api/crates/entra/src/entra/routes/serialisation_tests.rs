//! Pre-refactor byte-for-byte serialisation pins for Microsoft Entra ID stored evidence, portable
//! check exports and operator API responses. Every fixture uses fixed timestamps with no network
//! or randomness.

use std::{collections::BTreeMap, path::PathBuf};

use chrono::{DateTime, TimeZone, Utc};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::{
    super::{
        Config, Credentials,
        auth::{AuthError, CredentialSource},
        collect::{
            AuditLogActivityCollection, Held, Holding, PrincipalKind, Read, Registration,
            RoleDefinition, Scope, SecureScoreProfiles, SharePointDomainRestrictionMode,
            SharePointSharingCapability, SharePointTenantSettings, Snapshot, User,
        },
        roster,
        rules::{
            self, AccountOutcome, Capability, Enforcement, EnforcementSource,
            EssentialEightSettings, Evidence, Exclusion, HolderKind, IdentityProtectionSettings,
            M365Settings, Part, ReadState,
        },
        run,
        source::SourceError,
    },
    Connection, ResultView, RunView, ScheduleView, test,
};
use crate::{
    access::{Member, Role},
    checks::CheckStatus,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState,
        identity_evidence::{Difference, DifferenceKind},
        portable,
    },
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

fn next_run_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 7, 12, 0, 0).unwrap()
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

fn fixture_run() -> (crate::connector_contract::CheckResult, Evidence, Config) {
    let config = fixture_config();
    let snapshot = fixture_snapshot();
    let (check, evidence) = rules::result(&snapshot, &config, started_at(), finished_at());
    (check, evidence, config)
}

fn fixture_connection(evidence: Evidence, config: &Config) -> Connection {
    Connection {
        access: Member::new("northwind", "priya", Role::Operator, &[]),
        configured: true,
        test: test(),
        permissions: rules::PERMISSIONS.to_vec(),
        registration_lag_hours: rules::REGISTRATION_LAG_HOURS,
        tenant_id: Some(config.tenant_id.clone()),
        client_id: Some(config.credentials.client_id().to_owned()),
        credential_source: Some(CredentialSource::ClientSecret),
        selected_accounts: config.legacy_accounts().map_or(0, <[String]>::len),
        schedule: Some(ScheduleView {
            enabled: true,
            interval_hours: 24,
        }),
        health: HealthState::Verified,
        disconnected: false,
        last_run: Some(RunView {
            started_at: started_at(),
            finished_at: Some(finished_at()),
            complete: Some(true),
            coverage: Some(CoverageState::Partial),
            sign_in_failure: None,
            requested: true,
            running: false,
        }),
        next_run_at: Some(next_run_at()),
        result: Some(ResultView {
            result: CheckStatus::Failed,
            coverage: CoverageState::Partial,
            coverage_reasons: vec![CoverageReason::UnconfirmedRoster],
            checked_at: finished_at(),
            check_id: "microsoft-entra-id-admin-mfa-fixture".to_owned(),
            evidence: Some(evidence),
        }),
        roster: Vec::new(),
    }
}

const HISTORICAL_ENTRA_EVIDENCE_JSON: &str = r#"{"capability":{"satisfied":2,"total":3},"enforcement":{"satisfied":2,"total":3},"securityDefaults":false,"eligibleAssignments":"read","registrationDetails":"read","conditionalAccess":"read","accounts":[{"objectId":"0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01","displayName":"Priya Shah","userPrincipalName":"priya.shah@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"capable","registered":true,"methods":["microsoftAuthenticatorPush"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"passed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02","displayName":"Marcus Lee","userPrincipalName":"marcus.lee@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"registered_not_capable","registered":true,"methods":["email"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"failed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03","displayName":"Ines Duarte","userPrincipalName":"ines.duarte@northwind.example","enabled":false,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"not_read","registered":null,"methods":[],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"excluded","excluded":"disabled","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04","displayName":"Lena Vogel","userPrincipalName":"lena.vogel@northwind.example","enabled":true,"roles":[{"role":"Privileged Role Administrator","held":"eligible","scope":"tenant"}],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_determined","enforcedBy":null,"policies":["Require MFA for administrators"],"outcome":"insufficient_evidence","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","displayName":"Omar Patel","userPrincipalName":"omar.patel@northwind.example","enabled":true,"roles":[],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_enforced","enforcedBy":null,"policies":[],"outcome":"excluded","excluded":"no_role","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"}],"otherHolders":[{"objectId":"0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05","displayName":"Sam Okafor","kind":"guest","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}]},{"objectId":"0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06","displayName":"Northwind deploy","kind":"service_principal","roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}]},{"objectId":"0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","displayName":"Devon Park","kind":"not_selected","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}]}]}"#;
const HISTORICAL_ENTRA_CHECK_EXPORT_JSON: &str = r#"{"format":"open-compliance.connector-check.v1","workspaceId":"northwind","checkId":"microsoft-entra-id-admin-mfa-c9c444db7b5f9e90e6abfb5698ec7c09e51527367a81c00984fcff48a91b5cc6","record":{"coverage":{"reasons":[],"state":"complete"},"observations":[{"detail":"Enabled","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: microsoftAuthenticatorPush","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: false; MFA registered: true; methods: email","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Disabled, so it is excluded","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not observed","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not determined: Conditional Access leaves it open: Require MFA for administrators","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: fido2","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (eligible through Privileged Identity Management)","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not enforced","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: fido2","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"None observed","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"conditional-access","label":"Conditional Access","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"eligible-assignments","label":"Eligible assignments","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (active)","key":"holder:0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05","label":"Guest, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"holder:0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06","label":"Service principal, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (active)","key":"holder:0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","label":"Not selected, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"registration-details","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Off","key":"security-defaults","label":"Security defaults","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"}],"outcome":"failed","rule":{"id":"microsoft-entra-id-admin-mfa","permissions":["RoleManagement.Read.Directory","RoleEligibilitySchedule.Read.Directory","GroupMember.ReadBasic.All","User.Read.All","AuditLog.Read.All","Policy.Read.All"],"provider":"entra","version":"microsoft-entra-id-admin-mfa@1"},"run":{"asOf":"2026-12-06T12:00:00Z","collectorVersion":"microsoft-graph-collector@1","finishedAt":"2026-12-06T12:00:00Z","requestedScope":["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01","0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02","0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03","0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04","0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07"],"startedAt":"2026-12-06T11:59:00Z","windowFrom":null},"target":{"id":"2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356","name":"2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356"}}}"#;

const EXPECTED_ENTRA_EVIDENCE_JSON: &str = r#"{"capability":{"satisfied":2,"total":3},"enforcement":{"satisfied":2,"total":3},"securityDefaults":false,"eligibleAssignments":"read","registrationDetails":"read","conditionalAccess":"read","accounts":[{"objectId":"0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01","displayName":"Priya Shah","userPrincipalName":"priya.shah@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"capable","registered":true,"methods":["microsoftAuthenticatorPush"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"passed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02","displayName":"Marcus Lee","userPrincipalName":"marcus.lee@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"registered_not_capable","registered":true,"methods":["email"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"failed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03","displayName":"Ines Duarte","userPrincipalName":"ines.duarte@northwind.example","enabled":false,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"not_read","registered":null,"methods":[],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"excluded","excluded":"disabled","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04","displayName":"Lena Vogel","userPrincipalName":"lena.vogel@northwind.example","enabled":true,"roles":[{"role":"Privileged Role Administrator","held":"eligible","scope":"tenant"}],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_determined","enforcedBy":null,"policies":["Require MFA for administrators"],"outcome":"insufficient_evidence","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","displayName":"Omar Patel","userPrincipalName":"omar.patel@northwind.example","enabled":true,"roles":[],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_enforced","enforcedBy":null,"policies":[],"outcome":"excluded","excluded":"no_role","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"}],"otherHolders":[{"objectId":"0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05","displayName":"Sam Okafor","userPrincipalName":"sam.okafor@partner.example","kind":"guest","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}],"exclusion":null},{"objectId":"0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06","displayName":"Northwind deploy","userPrincipalName":null,"kind":"service_principal","roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"exclusion":null},{"objectId":"0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","displayName":"Devon Park","userPrincipalName":"devon.park@northwind.example","kind":"not_selected","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}],"exclusion":null}],"differences":[{"userId":"0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","kind":"removed"},{"userId":"0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","kind":"unexpected"}]}"#;
const EXPECTED_ENTRA_CHECK_EXPORT_JSON: &str = r#"{"format":"open-compliance.connector-check.v1","workspaceId":"northwind","checkId":"microsoft-entra-id-admin-mfa-91954eae6340716b283fd168d3df9f0c404e6daea3d1f33a43303fcfaadb5fa9","record":{"coverage":{"reasons":["unconfirmed_roster"],"state":"partial"},"observations":[{"detail":"Enabled","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: microsoftAuthenticatorPush","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: false; MFA registered: true; methods: email","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Disabled, so it is excluded","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enforced by Conditional Access: Require MFA for administrators","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not observed","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"account:0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not determined: Conditional Access leaves it open: Require MFA for administrators","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: fido2","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (eligible through Privileged Identity Management)","key":"account:0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Enabled","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:enabled","label":"Account enabled","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Not enforced","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:enforcement","label":"MFA enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"MFA capable: true; MFA registered: true; methods: fido2","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:registration","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"None observed","key":"account:0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07:roles","label":"Directory roles","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"conditional-access","label":"Conditional Access","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"eligible-assignments","label":"Eligible assignments","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (active)","key":"holder:0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05","label":"Guest, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Global Administrator (active)","key":"holder:0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06","label":"Service principal, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Privileged Role Administrator (active)","key":"holder:0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","label":"Not selected, not evaluated","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Read","key":"registration-details","label":"Registration details","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"},{"detail":"Off","key":"security-defaults","label":"Security defaults","observedAt":"2026-12-06T12:00:00Z","source":"Microsoft Graph"}],"outcome":"failed","rule":{"id":"microsoft-entra-id-admin-mfa","permissions":["RoleManagement.Read.Directory","RoleEligibilitySchedule.Read.Directory","GroupMember.ReadBasic.All","User.Read.All","AuditLog.Read.All","Policy.Read.All"],"provider":"entra","version":"microsoft-entra-id-admin-mfa@1"},"run":{"asOf":"2026-12-06T12:00:00Z","collectorVersion":"microsoft-graph-collector@1","finishedAt":"2026-12-06T12:00:00Z","requestedScope":["0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01","0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02","0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03","0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04","0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356"],"startedAt":"2026-12-06T11:59:00Z","windowFrom":null},"target":{"id":"2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356","name":"2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356"}}}"#;
const EXPECTED_ENTRA_RESPONSE_JSON: &str = r#"{"access":{"workspaceId":"northwind","memberId":"priya","role":"operator"},"configured":true,"test":{"ruleId":"microsoft-entra-id-admin-mfa","title":"Administrator MFA"},"permissions":[{"permission":"RoleManagement.Read.Directory","unlocks":"Active directory role assignments and role names","licence":null},{"permission":"RoleEligibilitySchedule.Read.Directory","unlocks":"Eligible role assignments through Privileged Identity Management","licence":"Microsoft Entra ID P2 or Microsoft Entra ID Governance"},{"permission":"GroupMember.ReadBasic.All","unlocks":"Members of groups that hold a role","licence":null},{"permission":"User.Read.All","unlocks":"Whether each account is enabled and whether it is a guest","licence":null},{"permission":"AuditLog.Read.All","unlocks":"Registration details: MFA capable, MFA registered and the methods registered","licence":"Microsoft Entra ID P1 or P2"},{"permission":"Policy.Read.All","unlocks":"Security defaults and Conditional Access policies, which say whether MFA is enforced","licence":"Microsoft Entra ID P1"},{"permission":"Device.Read.All","unlocks":"Directory device operating systems, versions and approximate last sign-in times","licence":null},{"permission":"BackupRestore-Control.Read.All","unlocks":"Microsoft 365 Backup Storage service status","licence":"Microsoft 365 Backup Storage and a registered Backup Controller app"},{"permission":"BackupRestore-Configuration.Read.All","unlocks":"Microsoft 365 Backup protection policies and retention settings","licence":"Microsoft 365 Backup Storage and a registered Backup Controller app"},{"permission":"BackupRestore-Restore.Read.All","unlocks":"Microsoft 365 Backup restore sessions and artifact outcomes","licence":"Microsoft 365 Backup Storage and a registered Backup Controller app"},{"permission":"SharePointTenantSettings.Read.All","unlocks":"SharePoint and OneDrive tenant external sharing capability, domain restrictions, and legacy protocol settings","licence":"Microsoft 365 plan with SharePoint Online"},{"permission":"SecurityAlert.Read.All","unlocks":"Active Microsoft 365 and Defender XDR security alerts","licence":"Microsoft Defender XDR / Microsoft 365 Defender"},{"permission":"SecurityEvents.Read.All","unlocks":"Microsoft Secure Score snapshots and control profiles","licence":"Microsoft 365 tenant with Microsoft Secure Score"},{"permission":"AuditLogsQuery-Exchange.Read.All","unlocks":"Purview Unified Audit Log search queries and Exchange Online audit records","licence":"Microsoft Purview Audit (Standard or Premium, global cloud)"},{"permission":"AuditLogsQuery-SharePoint.Read.All","unlocks":"Purview Unified Audit Log search queries and SharePoint Online audit records","licence":"Microsoft Purview Audit (Standard or Premium, global cloud)"},{"permission":"AuditLogsQuery-OneDrive.Read.All","unlocks":"Purview Unified Audit Log search queries and OneDrive for Business audit records","licence":"Microsoft Purview Audit (Standard or Premium, global cloud)"},{"permission":"AuditLogsQuery-Entra.Read.All","unlocks":"Purview Unified Audit Log search queries and Microsoft Entra ID audit records","licence":"Microsoft Purview Audit (Standard or Premium, global cloud)"},{"permission":"IdentityRiskEvent.Read.All","unlocks":"Microsoft Entra ID Protection risk detections and triage state","licence":"Microsoft Entra ID P2"}],"registrationLagHours":36,"tenantId":"2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356","clientId":"4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340","credentialSource":"client_secret","selectedAccounts":5,"schedule":{"enabled":true,"intervalHours":24},"health":"verified","disconnected":false,"lastRun":{"startedAt":"2026-12-06T11:59:00Z","finishedAt":"2026-12-06T12:00:00Z","complete":true,"coverage":"partial","signInFailure":null,"requested":true,"running":false},"nextRunAt":"2026-12-07T12:00:00Z","result":{"result":"failed","coverage":"partial","coverageReasons":["unconfirmed_roster"],"checkedAt":"2026-12-06T12:00:00Z","checkId":"microsoft-entra-id-admin-mfa-fixture","evidence":{"capability":{"satisfied":2,"total":3},"enforcement":{"satisfied":2,"total":3},"securityDefaults":false,"eligibleAssignments":"read","registrationDetails":"read","conditionalAccess":"read","accounts":[{"objectId":"0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01","displayName":"Priya Shah","userPrincipalName":"priya.shah@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"capable","registered":true,"methods":["microsoftAuthenticatorPush"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"passed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02","displayName":"Marcus Lee","userPrincipalName":"marcus.lee@northwind.example","enabled":true,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"registered_not_capable","registered":true,"methods":["email"],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"failed","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03","displayName":"Ines Duarte","userPrincipalName":"ines.duarte@northwind.example","enabled":false,"roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"capability":"not_read","registered":null,"methods":[],"enforcement":"enforced","enforcedBy":"conditional_access","policies":["Require MFA for administrators"],"outcome":"excluded","excluded":"disabled","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04","displayName":"Lena Vogel","userPrincipalName":"lena.vogel@northwind.example","enabled":true,"roles":[{"role":"Privileged Role Administrator","held":"eligible","scope":"tenant"}],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_determined","enforcedBy":null,"policies":["Require MFA for administrators"],"outcome":"insufficient_evidence","excluded":null,"accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"},{"objectId":"0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","displayName":"Omar Patel","userPrincipalName":"omar.patel@northwind.example","enabled":true,"roles":[],"capability":"capable","registered":true,"methods":["fido2"],"enforcement":"not_enforced","enforcedBy":null,"policies":[],"outcome":"excluded","excluded":"no_role","accountObservedAt":"2026-12-06T12:00:00Z","rolesObservedAt":"2026-12-06T12:00:00Z","registrationObservedAt":"2026-12-06T12:00:00Z","enforcementObservedAt":"2026-12-06T12:00:00Z"}],"otherHolders":[{"objectId":"0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05","displayName":"Sam Okafor","userPrincipalName":"sam.okafor@partner.example","kind":"guest","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}],"exclusion":null},{"objectId":"0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06","displayName":"Northwind deploy","userPrincipalName":null,"kind":"service_principal","roles":[{"role":"Global Administrator","held":"active","scope":"tenant"}],"exclusion":null},{"objectId":"0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","displayName":"Devon Park","userPrincipalName":"devon.park@northwind.example","kind":"not_selected","roles":[{"role":"Privileged Role Administrator","held":"active","scope":"tenant"}],"exclusion":null}],"differences":[{"userId":"0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07","kind":"removed"},{"userId":"0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08","kind":"unexpected"}]}},"roster":[]}"#;

#[test]
fn entra_fixture_covers_every_account_and_holder_variant() {
    let (check, evidence, _) = fixture_run();
    let find = |id: &str| {
        evidence
            .accounts
            .iter()
            .find(|account| account.object_id == id)
            .unwrap()
    };

    assert_eq!(
        evidence.capability,
        Part {
            satisfied: 2,
            total: 3,
        }
    );
    assert_eq!(
        evidence.enforcement,
        Part {
            satisfied: 2,
            total: 3,
        }
    );

    let priya = find(PRIYA);
    assert_eq!(priya.outcome, AccountOutcome::Passed);
    assert_eq!(priya.capability, Capability::Capable);
    assert_eq!(priya.enforcement, Enforcement::Enforced);
    assert_eq!(
        priya.enforced_by,
        Some(EnforcementSource::ConditionalAccess)
    );

    let marcus = find(MARCUS);
    assert_eq!(marcus.outcome, AccountOutcome::Failed);
    assert_eq!(marcus.capability, Capability::RegisteredNotCapable);
    assert_eq!(marcus.enforcement, Enforcement::Enforced);

    let ines = find(INES);
    assert_eq!(ines.outcome, AccountOutcome::Excluded);
    assert_eq!(ines.excluded, Some(Exclusion::Disabled));
    assert_eq!(ines.capability, Capability::NotRead);

    let lena = find(LENA);
    assert_eq!(lena.outcome, AccountOutcome::InsufficientEvidence);
    assert_eq!(lena.capability, Capability::Capable);
    assert_eq!(lena.enforcement, Enforcement::NotDetermined);
    assert_eq!(lena.roles[0].held, Held::Eligible);

    let no_role = find(NO_ROLE);
    assert_eq!(no_role.outcome, AccountOutcome::Excluded);
    assert_eq!(no_role.excluded, Some(Exclusion::NoRole));
    assert_eq!(no_role.enforcement, Enforcement::NotEnforced);

    let holder_kinds: Vec<(&str, HolderKind)> = evidence
        .other_holders
        .iter()
        .map(|holder| (holder.object_id.as_str(), holder.kind))
        .collect();
    assert_eq!(
        holder_kinds,
        vec![
            (GUEST, HolderKind::Guest),
            (AUTOMATION, HolderKind::ServicePrincipal),
            (UNSELECTED, HolderKind::NotSelected),
        ]
    );

    let bundle = portable::export("northwind", &check).unwrap();
    let verification = bundle.replay([rules::RULE]).unwrap();
    assert_eq!(verification.outcome, ContractOutcome::Failed);
}

#[test]
fn entra_evidence_serialises_to_pinned_json_bytes_and_round_trips() {
    let (_, evidence, _) = fixture_run();
    let actual = serde_json::to_string(&evidence).unwrap();
    assert_eq!(
        actual, EXPECTED_ENTRA_EVIDENCE_JSON,
        "Entra evidence JSON drifted from pinned main bytes:\n{actual}"
    );
    let round_tripped: Evidence = serde_json::from_str(EXPECTED_ENTRA_EVIDENCE_JSON).unwrap();
    assert_eq!(round_tripped, evidence);
}

#[test]
fn entra_portable_check_export_serialises_to_pinned_json_bytes() {
    let (check, _, _) = fixture_run();
    let bundle = portable::export("northwind", &check).unwrap();
    let actual = serde_json::to_string(&bundle).unwrap();
    assert_eq!(
        actual, EXPECTED_ENTRA_CHECK_EXPORT_JSON,
        "Entra portable check export JSON drifted from pinned main bytes:\n{actual}"
    );
}

#[test]
fn entra_connection_response_serialises_to_pinned_json_bytes() {
    let (_, evidence, config) = fixture_run();
    let connection = fixture_connection(evidence, &config);
    let actual = serde_json::to_string(&connection).unwrap();
    assert_eq!(
        actual, EXPECTED_ENTRA_RESPONSE_JSON,
        "Entra connection response JSON drifted from pinned main bytes:\n{actual}"
    );
}

#[test]
fn historical_pre_roster_evidence_and_portable_bundle_still_deserialize_and_replay_offline() {
    let evidence: Evidence = serde_json::from_str(HISTORICAL_ENTRA_EVIDENCE_JSON).unwrap();
    assert!(evidence.differences.is_empty());
    assert_eq!(evidence.other_holders.len(), 3);
    assert!(
        evidence
            .other_holders
            .iter()
            .all(|holder| holder.user_principal_name.is_none() && holder.exclusion.is_none())
    );

    let bundle: portable::Bundle =
        serde_json::from_str(HISTORICAL_ENTRA_CHECK_EXPORT_JSON).unwrap();
    let replayed = bundle.replay([rules::RULE]).unwrap();
    assert_eq!(replayed.outcome, ContractOutcome::Failed);

    let digest = format!(
        "sha256:{}",
        open_compliance_core::canonical_json::hex_lower(Sha256::digest(
            HISTORICAL_ENTRA_CHECK_EXPORT_JSON.as_bytes()
        ))
    );
    let verified = portable::verify(
        HISTORICAL_ENTRA_CHECK_EXPORT_JSON.as_bytes(),
        &digest,
        [rules::RULE],
    )
    .unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);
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
