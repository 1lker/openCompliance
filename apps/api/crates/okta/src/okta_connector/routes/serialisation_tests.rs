//! Pre-refactor byte-for-byte serialisation pins for Okta stored receipts, portable check exports
//! and operator API responses. Every fixture uses fixed timestamps with no network or randomness.

use chrono::{DateTime, NaiveDate, TimeZone, Utc};

use super::{
    super::{
        Trigger,
        roster::{Decision, Entry},
        rules::{
            Account, AdminConsolePolicy, Administrator, AuthenticatorEnrollment, Difference,
            DifferenceKind, Enforcement, Engine, Enrollment, Exclusion, Factor, Inputs, Outcome,
            Part, PolicyRule, RULE, Receipt, RoleGrant, Standing, result as check_result,
        },
    },
    Connection, Run, SCOPE_PURPOSES, Schedule, Scope,
};
use crate::{
    access::{Member, Role},
    connector_contract::{Outcome as ContractOutcome, health::HealthState, portable},
    people::PersonRef,
};

const PRIYA: &str = "00upriya0shah0000001";
const MARCUS: &str = "00umarcus0lee0000002";
const AIKO: &str = "00uaiko0tanaka000003";
const DEVON: &str = "00udevon0park0000004";
const SAM: &str = "00usam0carter0000005";
const TAREK: &str = "00utarek0haddad00006";
const LENA: &str = "00ulena0novak0000007";
const NORA: &str = "00unora0kim000000008";
const OMAR: &str = "00uomar0patel0000009";

const EVERYONE: &str = "00geveryone000000001";
const CONTRACTORS: &str = "00gcontractors000002";
const SUPPORT_ADMINS: &str = "00gsupportadmins0003";
const CHAIN_ADMINS: &str = "00gchainadmins000004";

fn started_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 11, 59, 0).unwrap()
}

fn observed_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 12, 0, 0).unwrap()
}

fn decided_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 5, 9, 0, 0).unwrap()
}

fn next_run_at() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 6, 18, 0, 0).unwrap()
}

fn lena_exclusion() -> Exclusion {
    Exclusion {
        user_id: LENA.to_owned(),
        reason: "Covers support until the new hire starts".to_owned(),
        expires_on: NaiveDate::from_ymd_opt(2999, 1, 31).unwrap(),
    }
}

fn direct_role(role_type: &str) -> RoleGrant {
    RoleGrant {
        role_type: role_type.to_owned(),
        label: Some(role_type.to_owned()),
        group_id: None,
    }
}

fn active_factor(factor_type: &str) -> Factor {
    Factor {
        factor_type: factor_type.to_owned(),
        status: "ACTIVE".to_owned(),
    }
}

fn fixture_inputs() -> Inputs {
    Inputs {
        org: "northwind.okta.com".to_owned(),
        observed_at: observed_at(),
        roster_user_ids: vec![
            PRIYA.to_owned(),
            MARCUS.to_owned(),
            AIKO.to_owned(),
            DEVON.to_owned(),
            SAM.to_owned(),
            TAREK.to_owned(),
            OMAR.to_owned(),
        ],
        exclusions: vec![lena_exclusion()],
        missing_scopes: Vec::new(),
        engine: Some(Engine::IdentityEngine),
        administrators: Some(vec![
            Administrator {
                user_id: PRIYA.to_owned(),
                roles: vec![direct_role("SUPER_ADMIN")],
            },
            Administrator {
                user_id: MARCUS.to_owned(),
                roles: vec![direct_role("ORG_ADMIN")],
            },
            Administrator {
                user_id: AIKO.to_owned(),
                roles: vec![direct_role("APP_ADMIN")],
            },
            Administrator {
                user_id: DEVON.to_owned(),
                roles: vec![direct_role("READ_ONLY_ADMIN")],
            },
            Administrator {
                user_id: SAM.to_owned(),
                roles: vec![direct_role("HELPDESK_ADMIN")],
            },
            Administrator {
                user_id: TAREK.to_owned(),
                roles: vec![direct_role("REPORT_ADMIN")],
            },
            Administrator {
                user_id: LENA.to_owned(),
                roles: vec![RoleGrant {
                    role_type: "USER_ADMIN".to_owned(),
                    label: Some("Group administrator".to_owned()),
                    group_id: Some(SUPPORT_ADMINS.to_owned()),
                }],
            },
            Administrator {
                user_id: NORA.to_owned(),
                roles: vec![direct_role("MOBILE_ADMIN")],
            },
        ]),
        discovery_error: None,
        accounts: vec![
            Account {
                user_id: PRIYA.to_owned(),
                login: Some("priya.shah@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![active_factor("push")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
            Account {
                user_id: MARCUS.to_owned(),
                login: Some("marcus.lee@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![active_factor("token:software:totp")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned(), CONTRACTORS.to_owned()],
            },
            Account {
                user_id: AIKO.to_owned(),
                login: Some("aiko.tanaka@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: Vec::new(),
                authenticator_enrollments: Some(Vec::new()),
                group_ids: vec![EVERYONE.to_owned()],
            },
            Account {
                user_id: DEVON.to_owned(),
                login: Some("devon.park@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: Vec::new(),
                authenticator_enrollments: Some(vec![AuthenticatorEnrollment {
                    authenticator_type: "app".to_owned(),
                    key: Some("okta_verify".to_owned()),
                    status: "ACTIVE".to_owned(),
                }]),
                group_ids: vec![EVERYONE.to_owned(), CHAIN_ADMINS.to_owned()],
            },
            Account {
                user_id: SAM.to_owned(),
                login: Some("sam.carter@northwind.example".to_owned()),
                status: "DEPROVISIONED".to_owned(),
                factors: vec![active_factor("push")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
            Account {
                user_id: TAREK.to_owned(),
                login: Some("tarek.haddad@northwind.example".to_owned()),
                status: "SUSPENDED".to_owned(),
                factors: vec![active_factor("push")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
            Account {
                user_id: LENA.to_owned(),
                login: Some("lena.novak@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![active_factor("webauthn")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned(), SUPPORT_ADMINS.to_owned()],
            },
            Account {
                user_id: NORA.to_owned(),
                login: Some("nora.kim@northwind.example".to_owned()),
                status: "ACTIVE".to_owned(),
                factors: vec![active_factor("push")],
                authenticator_enrollments: None,
                group_ids: vec![EVERYONE.to_owned()],
            },
        ],
        accounts_error: None,
        policy: Some(AdminConsolePolicy {
            policy_id: "rstconsole1".to_owned(),
            policy_name: "Okta Admin Console".to_owned(),
            app_id: "0oaconsole".to_owned(),
            rules: vec![
                PolicyRule {
                    id: "rulcontractors".to_owned(),
                    name: "Contractors".to_owned(),
                    status: "ACTIVE".to_owned(),
                    priority: Some(0),
                    access: Some("ALLOW".to_owned()),
                    verification_type: Some("ASSURANCE".to_owned()),
                    factor_mode: Some("1FA".to_owned()),
                    users_include: Vec::new(),
                    users_exclude: Vec::new(),
                    groups_include: vec![CONTRACTORS.to_owned()],
                    groups_exclude: Vec::new(),
                },
                PolicyRule {
                    id: "rulchain".to_owned(),
                    name: "Method chain admins".to_owned(),
                    status: "ACTIVE".to_owned(),
                    priority: Some(1),
                    access: Some("ALLOW".to_owned()),
                    verification_type: Some("AUTH_METHOD_CHAIN".to_owned()),
                    factor_mode: None,
                    users_include: Vec::new(),
                    users_exclude: Vec::new(),
                    groups_include: vec![CHAIN_ADMINS.to_owned()],
                    groups_exclude: Vec::new(),
                },
                PolicyRule {
                    id: "ruladmins".to_owned(),
                    name: "Administrators".to_owned(),
                    status: "ACTIVE".to_owned(),
                    priority: Some(2),
                    access: Some("ALLOW".to_owned()),
                    verification_type: Some("ASSURANCE".to_owned()),
                    factor_mode: Some("2FA".to_owned()),
                    users_include: Vec::new(),
                    users_exclude: Vec::new(),
                    groups_include: Vec::new(),
                    groups_exclude: Vec::new(),
                },
                PolicyRule {
                    id: "rulcatchall".to_owned(),
                    name: "Catch-all Rule".to_owned(),
                    status: "ACTIVE".to_owned(),
                    priority: Some(99),
                    access: Some("DENY".to_owned()),
                    verification_type: None,
                    factor_mode: None,
                    users_include: Vec::new(),
                    users_exclude: Vec::new(),
                    groups_include: Vec::new(),
                    groups_exclude: Vec::new(),
                },
            ],
        }),
        policy_error: None,
    }
}

fn fixture_receipt() -> Receipt {
    Receipt::new(fixture_inputs())
}

fn fixture_connection(receipt: Receipt) -> Connection {
    let operator = PersonRef {
        id: "priya".to_owned(),
        display_name: "Priya Shah".to_owned(),
        active: Some(true),
    };
    let exclusion = lena_exclusion();
    Connection {
        access: Member::new("northwind", "priya", Role::Operator, &[]),
        configured: true,
        org: Some("northwind.okta.com".to_owned()),
        health: HealthState::Verified,
        disconnected: false,
        schedule: Some(Schedule {
            enabled: true,
            interval_hours: 6,
        }),
        next_run_at: Some(next_run_at()),
        running: false,
        scopes: SCOPE_PURPOSES
            .iter()
            .map(|(scope, purpose)| Scope {
                scope,
                purpose,
                granted: Some(true),
            })
            .collect(),
        latest_run: Some(Run {
            trigger: Trigger::Manual,
            started_at: started_at(),
            finished_at: observed_at(),
            outcome: receipt.assessment.outcome,
            failure: None,
            check_id: "okta-admin-mfa-fixture".to_owned(),
            receipt,
        }),
        roster: vec![
            Entry {
                user_id: PRIYA.to_owned(),
                decision: Decision::Expected,
                reason: None,
                expires_on: None,
                decided_by: operator.clone(),
                decided_at: decided_at(),
            },
            Entry {
                user_id: LENA.to_owned(),
                decision: Decision::Excluded,
                reason: Some(exclusion.reason),
                expires_on: Some(exclusion.expires_on),
                decided_by: operator,
                decided_at: decided_at(),
            },
        ],
    }
}

const EXPECTED_OKTA_RECEIPT_JSON: &str = r#"{"ruleVersion":"okta.admin-mfa@1","inputs":{"org":"northwind.okta.com","observedAt":"2026-12-06T12:00:00Z","rosterUserIds":["00upriya0shah0000001","00umarcus0lee0000002","00uaiko0tanaka000003","00udevon0park0000004","00usam0carter0000005","00utarek0haddad00006","00uomar0patel0000009"],"exclusions":[{"userId":"00ulena0novak0000007","reason":"Covers support until the new hire starts","expiresOn":"2999-01-31"}],"missingScopes":[],"engine":"identity_engine","administrators":[{"userId":"00upriya0shah0000001","roles":[{"roleType":"SUPER_ADMIN","label":"SUPER_ADMIN","groupId":null}]},{"userId":"00umarcus0lee0000002","roles":[{"roleType":"ORG_ADMIN","label":"ORG_ADMIN","groupId":null}]},{"userId":"00uaiko0tanaka000003","roles":[{"roleType":"APP_ADMIN","label":"APP_ADMIN","groupId":null}]},{"userId":"00udevon0park0000004","roles":[{"roleType":"READ_ONLY_ADMIN","label":"READ_ONLY_ADMIN","groupId":null}]},{"userId":"00usam0carter0000005","roles":[{"roleType":"HELPDESK_ADMIN","label":"HELPDESK_ADMIN","groupId":null}]},{"userId":"00utarek0haddad00006","roles":[{"roleType":"REPORT_ADMIN","label":"REPORT_ADMIN","groupId":null}]},{"userId":"00ulena0novak0000007","roles":[{"roleType":"USER_ADMIN","label":"Group administrator","groupId":"00gsupportadmins0003"}]},{"userId":"00unora0kim000000008","roles":[{"roleType":"MOBILE_ADMIN","label":"MOBILE_ADMIN","groupId":null}]}],"discoveryError":null,"accounts":[{"userId":"00upriya0shah0000001","login":"priya.shah@northwind.example","status":"ACTIVE","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00umarcus0lee0000002","login":"marcus.lee@northwind.example","status":"ACTIVE","factors":[{"factorType":"token:software:totp","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001","00gcontractors000002"]},{"userId":"00uaiko0tanaka000003","login":"aiko.tanaka@northwind.example","status":"ACTIVE","factors":[],"authenticatorEnrollments":[],"groupIds":["00geveryone000000001"]},{"userId":"00udevon0park0000004","login":"devon.park@northwind.example","status":"ACTIVE","factors":[],"authenticatorEnrollments":[{"authenticatorType":"app","key":"okta_verify","status":"ACTIVE"}],"groupIds":["00geveryone000000001","00gchainadmins000004"]},{"userId":"00usam0carter0000005","login":"sam.carter@northwind.example","status":"DEPROVISIONED","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00utarek0haddad00006","login":"tarek.haddad@northwind.example","status":"SUSPENDED","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00ulena0novak0000007","login":"lena.novak@northwind.example","status":"ACTIVE","factors":[{"factorType":"webauthn","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001","00gsupportadmins0003"]},{"userId":"00unora0kim000000008","login":"nora.kim@northwind.example","status":"ACTIVE","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]}],"accountsError":null,"policy":{"policyId":"rstconsole1","policyName":"Okta Admin Console","appId":"0oaconsole","rules":[{"id":"rulcontractors","name":"Contractors","status":"ACTIVE","priority":0,"access":"ALLOW","verificationType":"ASSURANCE","factorMode":"1FA","usersInclude":[],"usersExclude":[],"groupsInclude":["00gcontractors000002"],"groupsExclude":[]},{"id":"rulchain","name":"Method chain admins","status":"ACTIVE","priority":1,"access":"ALLOW","verificationType":"AUTH_METHOD_CHAIN","factorMode":null,"usersInclude":[],"usersExclude":[],"groupsInclude":["00gchainadmins000004"],"groupsExclude":[]},{"id":"ruladmins","name":"Administrators","status":"ACTIVE","priority":2,"access":"ALLOW","verificationType":"ASSURANCE","factorMode":"2FA","usersInclude":[],"usersExclude":[],"groupsInclude":[],"groupsExclude":[]},{"id":"rulcatchall","name":"Catch-all Rule","status":"ACTIVE","priority":99,"access":"DENY","verificationType":null,"factorMode":null,"usersInclude":[],"usersExclude":[],"groupsInclude":[],"groupsExclude":[]}]},"policyError":null},"assessment":{"outcome":"failed","coverage":"partial","coverageReasons":["source_unavailable","unconfirmed_roster"],"enrollment":{"satisfied":2,"total":4},"enforcement":{"satisfied":2,"total":4},"accounts":[{"userId":"00uaiko0tanaka000003","login":"aiko.tanaka@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"APP_ADMIN","label":"APP_ADMIN","groupId":null}],"factorTypes":[],"enrollment":"not_enrolled","smsOrVoiceOnly":false,"enforcement":"enforced","appliedRuleId":"ruladmins","appliedRuleName":"Administrators","outcome":"failed","exclusion":null},{"userId":"00udevon0park0000004","login":"devon.park@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"READ_ONLY_ADMIN","label":"READ_ONLY_ADMIN","groupId":null}],"factorTypes":[],"enrollment":"undetermined","smsOrVoiceOnly":false,"enforcement":"undetermined","appliedRuleId":"rulchain","appliedRuleName":"Method chain admins","outcome":"insufficient_evidence","exclusion":null},{"userId":"00ulena0novak0000007","login":"lena.novak@northwind.example","status":"ACTIVE","standing":"excluded","roles":[{"roleType":"USER_ADMIN","label":"Group administrator","groupId":"00gsupportadmins0003"}],"factorTypes":["webauthn"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":{"userId":"00ulena0novak0000007","reason":"Covers support until the new hire starts","expiresOn":"2999-01-31"}},{"userId":"00umarcus0lee0000002","login":"marcus.lee@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"ORG_ADMIN","label":"ORG_ADMIN","groupId":null}],"factorTypes":["token:software:totp"],"enrollment":"enrolled","smsOrVoiceOnly":false,"enforcement":"not_enforced","appliedRuleId":"rulcontractors","appliedRuleName":"Contractors","outcome":"failed","exclusion":null},{"userId":"00unora0kim000000008","login":"nora.kim@northwind.example","status":"ACTIVE","standing":"outside_roster","roles":[{"roleType":"MOBILE_ADMIN","label":"MOBILE_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00uomar0patel0000009","login":null,"status":null,"standing":"unread","roles":[],"factorTypes":[],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00upriya0shah0000001","login":"priya.shah@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"SUPER_ADMIN","label":"SUPER_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":"enrolled","smsOrVoiceOnly":false,"enforcement":"enforced","appliedRuleId":"ruladmins","appliedRuleName":"Administrators","outcome":"passed","exclusion":null},{"userId":"00usam0carter0000005","login":"sam.carter@northwind.example","status":"DEPROVISIONED","standing":"deactivated","roles":[{"roleType":"HELPDESK_ADMIN","label":"HELPDESK_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00utarek0haddad00006","login":"tarek.haddad@northwind.example","status":"SUSPENDED","standing":"suspended","roles":[{"roleType":"REPORT_ADMIN","label":"REPORT_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null}],"differences":[{"userId":"00unora0kim000000008","kind":"unexpected"},{"userId":"00uomar0patel0000009","kind":"removed"}]}}"#;
const EXPECTED_OKTA_CHECK_EXPORT_JSON: &str = r#"{"format":"open-compliance.connector-check.v1","workspaceId":"northwind","checkId":"okta-admin-mfa-36afd664c9b8c625958f24952f559cd591885f4aff1f0c94f85714721a1de9a1","record":{"coverage":{"reasons":["source_unavailable","unconfirmed_roster"],"state":"partial"},"observations":[{"detail":"Status ACTIVE; holds APP_ADMIN directly; no active factor. Multi-factor enrollment is not enrolled and enforcement is enforced, decided by the Admin Console rule Administrators.","key":"account-00uaiko0tanaka000003","label":"Administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00uaiko0tanaka000003"},{"detail":"Status ACTIVE; holds READ_ONLY_ADMIN directly; no active factor. Multi-factor enrollment is not decided and enforcement is not decided, decided by the Admin Console rule Method chain admins.","key":"account-00udevon0park0000004","label":"Administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00udevon0park0000004"},{"detail":"Status ACTIVE; holds USER_ADMIN through group 00gsupportadmins0003; active factors webauthn. Excluded until the end of 31 Jan 2999 UTC: Covers support until the new hire starts. Not evaluated.","key":"account-00ulena0novak0000007","label":"Excluded administrator","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00ulena0novak0000007"},{"detail":"Status ACTIVE; holds ORG_ADMIN directly; active factors token:software:totp. Multi-factor enrollment is enrolled and enforcement is not enforced, decided by the Admin Console rule Contractors.","key":"account-00umarcus0lee0000002","label":"Administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00umarcus0lee0000002"},{"detail":"Status ACTIVE; holds MOBILE_ADMIN directly; active factors push. Not evaluated until an operator adds it to the roster or excludes it.","key":"account-00unora0kim000000008","label":"Administrator outside the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00unora0kim000000008"},{"detail":"Status unknown; holds no admin role; no active factor. Not evaluated: Okta returned no account.","key":"account-00uomar0patel0000009","label":"Roster account Okta did not return","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00uomar0patel0000009"},{"detail":"Status ACTIVE; holds SUPER_ADMIN directly; active factors push. Multi-factor enrollment is enrolled and enforcement is enforced, decided by the Admin Console rule Administrators.","key":"account-00upriya0shah0000001","label":"Administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00upriya0shah0000001"},{"detail":"Status DEPROVISIONED; holds HELPDESK_ADMIN directly; active factors push. Listed and not evaluated: the account is not active.","key":"account-00usam0carter0000005","label":"Deactivated administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00usam0carter0000005"},{"detail":"Status SUSPENDED; holds REPORT_ADMIN directly; active factors push. Listed and not evaluated: the account is not active.","key":"account-00utarek0haddad00006","label":"Suspended administrator in the roster","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API, user 00utarek0haddad00006"},{"detail":"2 of 4 active administrators in the roster are held to two factors by the Admin Console policy. This part did not pass.","key":"enforcement","label":"Admin Console policy enforcement","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API"},{"detail":"2 of 4 active administrators in the roster have a factor enrolled that proves possession of a device or key. This part did not pass.","key":"enrollment","label":"Multi-factor enrollment","observedAt":"2026-12-06T12:00:00Z","source":"Okta Management API"}],"outcome":"failed","rule":{"id":"okta.admin-mfa","permissions":["okta.users.read","okta.roles.read","okta.groups.read","okta.policies.read"],"provider":"okta","version":"okta.admin-mfa@1"},"run":{"asOf":"2026-12-06T12:00:00Z","collectorVersion":"okta-admin-collector@1","finishedAt":"2026-12-06T12:00:00Z","requestedScope":["00uaiko0tanaka000003","00udevon0park0000004","00umarcus0lee0000002","00uomar0patel0000009","00upriya0shah0000001","00usam0carter0000005","00utarek0haddad00006","northwind.okta.com"],"startedAt":"2026-12-06T11:59:00Z","windowFrom":null},"target":{"id":"northwind.okta.com","name":"Okta northwind.okta.com"}}}"#;
const EXPECTED_OKTA_RESPONSE_JSON: &str = r#"{"access":{"workspaceId":"northwind","memberId":"priya","role":"operator"},"configured":true,"org":"northwind.okta.com","health":"verified","disconnected":false,"schedule":{"enabled":true,"intervalHours":6},"nextRunAt":"2026-12-06T18:00:00Z","running":false,"scopes":[{"scope":"okta.users.read","purpose":"Each administrator's status, enrolled factors, authenticator enrollments and groups.","granted":true},{"scope":"okta.roles.read","purpose":"Who holds an admin role, and the roles each user and group holds.","granted":true},{"scope":"okta.groups.read","purpose":"Every group and its members, to find roles held through a group.","granted":true},{"scope":"okta.policies.read","purpose":"The Okta Admin Console authentication policy and its rules.","granted":true}],"latestRun":{"trigger":"manual","startedAt":"2026-12-06T11:59:00Z","finishedAt":"2026-12-06T12:00:00Z","outcome":"failed","failure":null,"checkId":"okta-admin-mfa-fixture","receipt":{"ruleVersion":"okta.admin-mfa@1","inputs":{"org":"northwind.okta.com","observedAt":"2026-12-06T12:00:00Z","rosterUserIds":["00upriya0shah0000001","00umarcus0lee0000002","00uaiko0tanaka000003","00udevon0park0000004","00usam0carter0000005","00utarek0haddad00006","00uomar0patel0000009"],"exclusions":[{"userId":"00ulena0novak0000007","reason":"Covers support until the new hire starts","expiresOn":"2999-01-31"}],"missingScopes":[],"engine":"identity_engine","administrators":[{"userId":"00upriya0shah0000001","roles":[{"roleType":"SUPER_ADMIN","label":"SUPER_ADMIN","groupId":null}]},{"userId":"00umarcus0lee0000002","roles":[{"roleType":"ORG_ADMIN","label":"ORG_ADMIN","groupId":null}]},{"userId":"00uaiko0tanaka000003","roles":[{"roleType":"APP_ADMIN","label":"APP_ADMIN","groupId":null}]},{"userId":"00udevon0park0000004","roles":[{"roleType":"READ_ONLY_ADMIN","label":"READ_ONLY_ADMIN","groupId":null}]},{"userId":"00usam0carter0000005","roles":[{"roleType":"HELPDESK_ADMIN","label":"HELPDESK_ADMIN","groupId":null}]},{"userId":"00utarek0haddad00006","roles":[{"roleType":"REPORT_ADMIN","label":"REPORT_ADMIN","groupId":null}]},{"userId":"00ulena0novak0000007","roles":[{"roleType":"USER_ADMIN","label":"Group administrator","groupId":"00gsupportadmins0003"}]},{"userId":"00unora0kim000000008","roles":[{"roleType":"MOBILE_ADMIN","label":"MOBILE_ADMIN","groupId":null}]}],"discoveryError":null,"accounts":[{"userId":"00upriya0shah0000001","login":"priya.shah@northwind.example","status":"ACTIVE","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00umarcus0lee0000002","login":"marcus.lee@northwind.example","status":"ACTIVE","factors":[{"factorType":"token:software:totp","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001","00gcontractors000002"]},{"userId":"00uaiko0tanaka000003","login":"aiko.tanaka@northwind.example","status":"ACTIVE","factors":[],"authenticatorEnrollments":[],"groupIds":["00geveryone000000001"]},{"userId":"00udevon0park0000004","login":"devon.park@northwind.example","status":"ACTIVE","factors":[],"authenticatorEnrollments":[{"authenticatorType":"app","key":"okta_verify","status":"ACTIVE"}],"groupIds":["00geveryone000000001","00gchainadmins000004"]},{"userId":"00usam0carter0000005","login":"sam.carter@northwind.example","status":"DEPROVISIONED","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00utarek0haddad00006","login":"tarek.haddad@northwind.example","status":"SUSPENDED","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]},{"userId":"00ulena0novak0000007","login":"lena.novak@northwind.example","status":"ACTIVE","factors":[{"factorType":"webauthn","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001","00gsupportadmins0003"]},{"userId":"00unora0kim000000008","login":"nora.kim@northwind.example","status":"ACTIVE","factors":[{"factorType":"push","status":"ACTIVE"}],"authenticatorEnrollments":null,"groupIds":["00geveryone000000001"]}],"accountsError":null,"policy":{"policyId":"rstconsole1","policyName":"Okta Admin Console","appId":"0oaconsole","rules":[{"id":"rulcontractors","name":"Contractors","status":"ACTIVE","priority":0,"access":"ALLOW","verificationType":"ASSURANCE","factorMode":"1FA","usersInclude":[],"usersExclude":[],"groupsInclude":["00gcontractors000002"],"groupsExclude":[]},{"id":"rulchain","name":"Method chain admins","status":"ACTIVE","priority":1,"access":"ALLOW","verificationType":"AUTH_METHOD_CHAIN","factorMode":null,"usersInclude":[],"usersExclude":[],"groupsInclude":["00gchainadmins000004"],"groupsExclude":[]},{"id":"ruladmins","name":"Administrators","status":"ACTIVE","priority":2,"access":"ALLOW","verificationType":"ASSURANCE","factorMode":"2FA","usersInclude":[],"usersExclude":[],"groupsInclude":[],"groupsExclude":[]},{"id":"rulcatchall","name":"Catch-all Rule","status":"ACTIVE","priority":99,"access":"DENY","verificationType":null,"factorMode":null,"usersInclude":[],"usersExclude":[],"groupsInclude":[],"groupsExclude":[]}]},"policyError":null},"assessment":{"outcome":"failed","coverage":"partial","coverageReasons":["source_unavailable","unconfirmed_roster"],"enrollment":{"satisfied":2,"total":4},"enforcement":{"satisfied":2,"total":4},"accounts":[{"userId":"00uaiko0tanaka000003","login":"aiko.tanaka@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"APP_ADMIN","label":"APP_ADMIN","groupId":null}],"factorTypes":[],"enrollment":"not_enrolled","smsOrVoiceOnly":false,"enforcement":"enforced","appliedRuleId":"ruladmins","appliedRuleName":"Administrators","outcome":"failed","exclusion":null},{"userId":"00udevon0park0000004","login":"devon.park@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"READ_ONLY_ADMIN","label":"READ_ONLY_ADMIN","groupId":null}],"factorTypes":[],"enrollment":"undetermined","smsOrVoiceOnly":false,"enforcement":"undetermined","appliedRuleId":"rulchain","appliedRuleName":"Method chain admins","outcome":"insufficient_evidence","exclusion":null},{"userId":"00ulena0novak0000007","login":"lena.novak@northwind.example","status":"ACTIVE","standing":"excluded","roles":[{"roleType":"USER_ADMIN","label":"Group administrator","groupId":"00gsupportadmins0003"}],"factorTypes":["webauthn"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":{"userId":"00ulena0novak0000007","reason":"Covers support until the new hire starts","expiresOn":"2999-01-31"}},{"userId":"00umarcus0lee0000002","login":"marcus.lee@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"ORG_ADMIN","label":"ORG_ADMIN","groupId":null}],"factorTypes":["token:software:totp"],"enrollment":"enrolled","smsOrVoiceOnly":false,"enforcement":"not_enforced","appliedRuleId":"rulcontractors","appliedRuleName":"Contractors","outcome":"failed","exclusion":null},{"userId":"00unora0kim000000008","login":"nora.kim@northwind.example","status":"ACTIVE","standing":"outside_roster","roles":[{"roleType":"MOBILE_ADMIN","label":"MOBILE_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00uomar0patel0000009","login":null,"status":null,"standing":"unread","roles":[],"factorTypes":[],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00upriya0shah0000001","login":"priya.shah@northwind.example","status":"ACTIVE","standing":"evaluated","roles":[{"roleType":"SUPER_ADMIN","label":"SUPER_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":"enrolled","smsOrVoiceOnly":false,"enforcement":"enforced","appliedRuleId":"ruladmins","appliedRuleName":"Administrators","outcome":"passed","exclusion":null},{"userId":"00usam0carter0000005","login":"sam.carter@northwind.example","status":"DEPROVISIONED","standing":"deactivated","roles":[{"roleType":"HELPDESK_ADMIN","label":"HELPDESK_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null},{"userId":"00utarek0haddad00006","login":"tarek.haddad@northwind.example","status":"SUSPENDED","standing":"suspended","roles":[{"roleType":"REPORT_ADMIN","label":"REPORT_ADMIN","groupId":null}],"factorTypes":["push"],"enrollment":null,"smsOrVoiceOnly":false,"enforcement":null,"appliedRuleId":null,"appliedRuleName":null,"outcome":null,"exclusion":null}],"differences":[{"userId":"00unora0kim000000008","kind":"unexpected"},{"userId":"00uomar0patel0000009","kind":"removed"}]}}},"roster":[{"userId":"00upriya0shah0000001","decision":"expected","reason":null,"expiresOn":null,"decidedBy":{"id":"priya","displayName":"Priya Shah","active":true},"decidedAt":"2026-12-05T09:00:00Z"},{"userId":"00ulena0novak0000007","decision":"excluded","reason":"Covers support until the new hire starts","expiresOn":"2999-01-31","decidedBy":{"id":"priya","displayName":"Priya Shah","active":true},"decidedAt":"2026-12-05T09:00:00Z"}]}"#;

#[test]
fn okta_fixture_covers_every_shared_and_standing_variant() {
    let receipt = fixture_receipt();
    let assessment = &receipt.assessment;
    let find = |id: &str| {
        assessment
            .accounts
            .iter()
            .find(|account| account.user_id == id)
            .unwrap()
    };

    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(
        assessment.enrollment,
        Part {
            satisfied: 2,
            total: 4,
        }
    );
    assert_eq!(
        assessment.enforcement,
        Part {
            satisfied: 2,
            total: 4,
        }
    );

    let priya = find(PRIYA);
    assert_eq!(priya.standing, Standing::Evaluated);
    assert_eq!(priya.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(priya.enforcement, Some(Enforcement::Enforced));
    assert_eq!(priya.outcome, Some(Outcome::Passed));

    let marcus = find(MARCUS);
    assert_eq!(marcus.standing, Standing::Evaluated);
    assert_eq!(marcus.enrollment, Some(Enrollment::Enrolled));
    assert_eq!(marcus.enforcement, Some(Enforcement::NotEnforced));
    assert_eq!(marcus.outcome, Some(Outcome::Failed));

    let aiko = find(AIKO);
    assert_eq!(aiko.standing, Standing::Evaluated);
    assert_eq!(aiko.enrollment, Some(Enrollment::NotEnrolled));
    assert_eq!(aiko.enforcement, Some(Enforcement::Enforced));
    assert_eq!(aiko.outcome, Some(Outcome::Failed));

    let devon = find(DEVON);
    assert_eq!(devon.standing, Standing::Evaluated);
    assert_eq!(devon.enrollment, Some(Enrollment::Undetermined));
    assert_eq!(devon.enforcement, Some(Enforcement::Undetermined));
    assert_eq!(devon.outcome, Some(Outcome::InsufficientEvidence));

    let sam = find(SAM);
    assert_eq!(sam.standing, Standing::Deactivated);
    assert_eq!(sam.outcome, None);

    let tarek = find(TAREK);
    assert_eq!(tarek.standing, Standing::Suspended);
    assert_eq!(tarek.outcome, None);

    let lena = find(LENA);
    assert_eq!(lena.standing, Standing::Excluded);
    assert_eq!(lena.exclusion, Some(lena_exclusion()));
    assert_eq!(lena.outcome, None);

    let nora = find(NORA);
    assert_eq!(nora.standing, Standing::OutsideRoster);
    assert_eq!(nora.outcome, None);

    let omar = find(OMAR);
    assert_eq!(omar.standing, Standing::Unread);
    assert_eq!(omar.outcome, None);

    assert_eq!(
        assessment.differences,
        vec![
            Difference {
                user_id: NORA.to_owned(),
                kind: DifferenceKind::Unexpected,
            },
            Difference {
                user_id: OMAR.to_owned(),
                kind: DifferenceKind::Removed,
            },
        ]
    );

    let check = check_result(&receipt.inputs, &receipt.assessment, started_at());
    let bundle = portable::export("northwind", &check).unwrap();
    let verification = bundle.replay([RULE]).unwrap();
    assert_eq!(verification.outcome, ContractOutcome::Failed);
}

#[test]
fn okta_receipt_serialises_to_pinned_json_bytes_and_round_trips() {
    let receipt = fixture_receipt();
    let actual = serde_json::to_string(&receipt).unwrap();
    assert_eq!(
        actual, EXPECTED_OKTA_RECEIPT_JSON,
        "Okta receipt JSON drifted from pinned main bytes:\n{actual}"
    );
    let round_tripped: Receipt = serde_json::from_str(EXPECTED_OKTA_RECEIPT_JSON).unwrap();
    assert_eq!(round_tripped, receipt);
}

#[test]
fn okta_portable_check_export_serialises_to_pinned_json_bytes() {
    let receipt = fixture_receipt();
    let check = check_result(&receipt.inputs, &receipt.assessment, started_at());
    let bundle = portable::export("northwind", &check).unwrap();
    let actual = serde_json::to_string(&bundle).unwrap();
    assert_eq!(
        actual, EXPECTED_OKTA_CHECK_EXPORT_JSON,
        "Okta portable check export JSON drifted from pinned main bytes:\n{actual}"
    );
}

#[test]
fn okta_connection_response_serialises_to_pinned_json_bytes() {
    let connection = fixture_connection(fixture_receipt());
    let actual = serde_json::to_string(&connection).unwrap();
    assert_eq!(
        actual, EXPECTED_OKTA_RESPONSE_JSON,
        "Okta connection response JSON drifted from pinned main bytes:\n{actual}"
    );
}
