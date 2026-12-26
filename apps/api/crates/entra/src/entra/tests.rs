//! Rule tests on recorded Microsoft Graph answers. No test calls Microsoft.

mod essential_eight;
mod m365;
mod risk_detections;

use std::{collections::HashMap, sync::Mutex};

use serde_json::{Value, json};

use super::{
    Config, Credentials,
    collect::{self},
    rules::{self, AccountOutcome, Capability, Enforcement, ReadState},
    source::{Fetch, SourceError},
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, Outcome},
};

pub(crate) const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const GLOBAL_ADMIN: &str = "62e90394-69f5-4237-9190-012177145e10";
const PRIVILEGED_ROLE_ADMIN: &str = "e8611ab8-c189-46e8-94e1-60213ab1f814";
/// Capable and enforced, through an active assignment.
pub(crate) const PRIYA: &str = "0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01";
/// Registered for MFA but not capable.
pub(crate) const MARCUS: &str = "0a1b2c3d-2222-4a5b-8c9d-0e1f2a3b4c02";
/// Disabled.
pub(crate) const INES: &str = "0a1b2c3d-3333-4a5b-8c9d-0e1f2a3b4c03";
/// Eligible only, through Privileged Identity Management.
pub(crate) const LENA: &str = "0a1b2c3d-4444-4a5b-8c9d-0e1f2a3b4c04";
const GUEST: &str = "0a1b2c3d-5555-4a5b-8c9d-0e1f2a3b4c05";
const AUTOMATION: &str = "0a1b2c3d-6666-4a5b-8c9d-0e1f2a3b4c06";

pub(crate) struct Recorded {
    responses: HashMap<String, Result<Value, SourceError>>,
    pub(crate) requested: Mutex<Vec<String>>,
}

impl Recorded {
    pub(crate) fn set(&mut self, url: String, response: Result<Value, SourceError>) {
        self.responses.insert(url, response);
    }

    pub(crate) fn refuse(&mut self, url: String) {
        self.set(url, Err(SourceError::Refused));
    }
}

impl Fetch for Recorded {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        self.requested
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(url.clone());
        self.responses
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }
}

pub(crate) fn config(accounts: &[&str]) -> Config {
    let mut accounts: Vec<String> = accounts.iter().map(|id| (*id).to_owned()).collect();
    accounts.sort();
    Config::fixture(
        "northwind".into(),
        TENANT.into(),
        accounts,
        Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-entra-secret".into(),
        },
    )
}

fn user(id: &str, name: &str, enabled: bool, kind: &str) -> Value {
    json!({
        "id": id,
        "displayName": name,
        "userPrincipalName": format!("{}@northwind.example", name.to_lowercase().replace(' ', ".")),
        "accountEnabled": enabled,
        "userType": kind
    })
}

fn principal(id: &str, kind: &str, name: &str) -> Value {
    json!({ "@odata.type": format!("#microsoft.graph.{kind}"), "id": id, "displayName": name })
}

fn assignment(id: &str, kind: &str, name: &str, role: &str) -> Value {
    json!({ "principalId": id, "roleDefinitionId": role, "directoryScopeId": "/",
            "principal": principal(id, kind, name) })
}

fn registration(capable: bool, registered: bool, methods: &[&str]) -> Value {
    json!({ "isMfaCapable": capable, "isMfaRegistered": registered, "methodsRegistered": methods })
}

/// A Conditional Access policy that requires MFA for the two privileged roles.
pub(crate) fn admin_policy() -> Value {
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

/// A tenant with one account per case, security defaults off and one Conditional Access
/// policy that requires MFA for the administrator roles.
pub(crate) fn tenant() -> Recorded {
    let mut recorded = Recorded {
        responses: HashMap::new(),
        requested: Mutex::new(Vec::new()),
    };
    recorded.set(
        collect::roles_url(),
        Ok(json!({ "value": [
            { "id": GLOBAL_ADMIN, "displayName": "Global Administrator", "templateId": GLOBAL_ADMIN },
            { "id": PRIVILEGED_ROLE_ADMIN, "displayName": "Privileged Role Administrator", "templateId": PRIVILEGED_ROLE_ADMIN }
        ] })),
    );
    recorded.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(MARCUS, "user", "Marcus Lee", GLOBAL_ADMIN),
            assignment(INES, "user", "Ines Duarte", GLOBAL_ADMIN),
            assignment(GUEST, "user", "Sam Okafor", PRIVILEGED_ROLE_ADMIN),
            assignment(AUTOMATION, "servicePrincipal", "Northwind deploy", GLOBAL_ADMIN)
        ] })),
    );
    recorded.set(
        collect::eligible_url(),
        Ok(json!({ "value": [
            assignment(LENA, "user", "Lena Vogel", PRIVILEGED_ROLE_ADMIN)
        ] })),
    );
    for (id, name, enabled, kind) in [
        (PRIYA, "Priya Shah", true, "Member"),
        (MARCUS, "Marcus Lee", true, "Member"),
        (INES, "Ines Duarte", false, "Member"),
        (LENA, "Lena Vogel", true, "Member"),
        (GUEST, "Sam Okafor", true, "Guest"),
    ] {
        recorded.set(collect::user_url(id), Ok(user(id, name, enabled, kind)));
    }
    recorded.set(
        collect::registration_url(PRIYA),
        Ok(registration(true, true, &["microsoftAuthenticatorPush"])),
    );
    recorded.set(
        collect::registration_url(MARCUS),
        Ok(registration(false, true, &["email"])),
    );
    // The report does not list disabled accounts.
    recorded.set(
        collect::registration_url(LENA),
        Ok(registration(true, true, &["fido2"])),
    );
    recorded.set(
        collect::security_defaults_url(),
        Ok(json!({ "isEnabled": false })),
    );
    recorded.set(
        collect::policies_url(),
        Ok(json!({ "value": [admin_policy()] })),
    );
    recorded
}

async fn evaluated(
    fetch: &Recorded,
    accounts: &[&str],
) -> (rules::Evidence, crate::connector_contract::CheckResult) {
    let config = config(accounts);
    let snapshot = collect::snapshot(fetch, &config).await;
    let (check, evidence) =
        rules::result(&snapshot, &config, chrono::Utc::now(), chrono::Utc::now());
    (evidence, check)
}

fn account<'a>(evidence: &'a rules::Evidence, id: &str) -> &'a rules::AccountEvidence {
    evidence
        .accounts
        .iter()
        .find(|account| account.object_id == id)
        .unwrap()
}

#[tokio::test]
async fn a_tenant_without_the_licence_gets_insufficient_evidence_that_names_it_not_a_fail() {
    let mut fetch = tenant();
    // Security defaults also settle enforcement for the eligible-only administrator.
    fetch.set(
        collect::security_defaults_url(),
        Ok(json!({ "isEnabled": true })),
    );
    let roster = &[PRIYA, MARCUS, INES, LENA];
    fetch.set(
        collect::registration_url(PRIYA),
        Ok(registration(false, false, &[])),
    );
    let (read, failed) = evaluated(&fetch, roster).await;
    assert_eq!(failed.outcome(), Outcome::Failed);
    // Every role holder was read. A role someone can activate counts and says so.
    assert!(read.administrators_read_at.is_some());
    assert!(account(&read, LENA).roles[0].on_demand);
    assert!(!account(&read, PRIYA).roles[0].on_demand);
    assert_eq!(
        failed.failing_resources(),
        [
            (PRIYA, "priya.shah@northwind.example"),
            (MARCUS, "marcus.lee@northwind.example")
        ]
        .map(|(id, name)| {
            crate::connector_contract::FailingResource::new(format!("user/{id}"), name)
        })
    );
    for id in [PRIYA, LENA] {
        fetch.refuse(collect::registration_url(id));
    }
    let (_, partial) = evaluated(&fetch, roster).await;
    assert_eq!(partial.outcome(), Outcome::Failed);
    assert!(partial.failing_resources().is_empty());
    let (evidence, check) = evaluated(&fetch, &[PRIYA, LENA]).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(evidence.registration_details, ReadState::Refused);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::OutOfLicence)
    );
    let named = check
        .observations()
        .iter()
        .find(|fact| fact.key == "registration-details")
        .unwrap();
    assert!(named.detail.contains(rules::REGISTRATION_LICENCE));
    assert_eq!(account(&evidence, PRIYA).capability, Capability::NotRead);
    assert_eq!(
        account(&evidence, PRIYA).outcome,
        AccountOutcome::InsufficientEvidence
    );
    // Registration details are no part of who holds a role; the list of eligible holders is, and
    // so is a holder whose kind Microsoft left out, who may be a group with members.
    assert!(evidence.administrators_read_at.is_some());
    let mut unread = tenant();
    unread.refuse(collect::eligible_url());
    let (evidence, _) = evaluated(&unread, roster).await;
    assert_eq!(evidence.administrators_read_at, None);
    // A tenant without the licence for Privileged Identity Management has no eligible holder, so
    // its list is whole. The check's own result stays what it is for a refusal.
    let mut unlicensed = tenant();
    unlicensed.set(
        collect::eligible_url(),
        Err(SourceError::NoPrivilegedIdentityManagement),
    );
    let (without_licence, check) = evaluated(&unlicensed, roster).await;
    assert!(without_licence.administrators_read_at.is_some());
    assert!(without_licence.privileged_identity_management_missing());
    let (_, refused) = evaluated(&unread, roster).await;
    assert_eq!(check.outcome(), refused.outcome());
    assert_eq!(check.collection().coverage, refused.collection().coverage);
    // The same answer for the group that gives a role keeps the list whole; a refusal does not.
    const GROUP: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
    unlicensed.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(GROUP, "group", "Admins", GLOBAL_ADMIN)] })),
    );
    unlicensed.set(collect::members_url(GROUP), Ok(json!({ "value": [] })));
    // A group that names someone who can activate its role contradicts the missing licence.
    let eligible_member = json!({ "value": [{ "accessId": "member", "principal": {
        "@odata.type": "#microsoft.graph.user", "id": LENA, "displayName": "Lena Vogel" } }] });
    for (answer, whole) in [
        (Err(SourceError::NoPrivilegedIdentityManagement), true),
        (Err(SourceError::Refused), false),
        (Ok(eligible_member), false),
    ] {
        // A listing asks with the quotes of its filter encoded.
        let url = collect::eligible_members_url(GROUP).replace('\'', "%27");
        unlicensed.set(url, answer);
        let (evidence, _) = evaluated(&unlicensed, roster).await;
        assert_eq!(evidence.administrators_read_at.is_some(), whole);
    }
    let mut unnamed = tenant();
    unnamed.set(
        collect::eligible_url(),
        Ok(json!({ "value": [assignment(LENA, "unknown", "Lena Vogel", GLOBAL_ADMIN)] })),
    );
    let (evidence, _) = evaluated(&unnamed, roster).await;
    assert_eq!(evidence.administrators_read_at, None);
    every_user_passes_only_on_what_microsoft_states();
}

/// The check on MFA for every user passes only when both lists are whole and each account that is
/// not left out is stated to be capable, and each result replays offline.
fn every_user_passes_only_on_what_microsoft_states() {
    use super::{source::Listing, users_mfa};
    use crate::{
        connector_contract::portable,
        test_settings::{Setting, Settings, State, TestParameterValue},
    };

    let config = config(&[]);
    let listing = |items: Vec<Value>, gap| Listing { items, gap };
    let member = |id: &str| user(id, "account", true, "Member");
    let without = |mut account: Value, field: &str| {
        account.as_object_mut().unwrap().remove(field);
        account
    };
    let row = |id: &str, capable: bool| json!({ "id": id, "isMfaCapable": capable });
    let excluding = |id: &str| {
        let parameter = &users_mfa::USERS_MFA_PARAMETERS.parameters[0];
        Settings::new(vec![Setting {
            key: parameter.key.to_owned(),
            label: parameter.label.to_owned(),
            state: State::Operator {
                value: TestParameterValue::Names {
                    names: vec![id.to_owned()],
                },
            },
        }])
    };
    let nobody = || Settings::defaults(users_mfa::USERS_MFA_PARAMETERS.parameters);
    let capable = || listing(vec![row(PRIYA, true)], None);
    let both = |second: Value| listing(vec![member(PRIYA), second], None);
    let (passed, failed, undecided) = (
        Outcome::Passed,
        Outcome::Failed,
        Outcome::InsufficientEvidence,
    );
    let refused = || listing(Vec::new(), Some(SourceError::Refused));
    let cases = [
        (
            "a disabled account",
            both(user(INES, "ines", false, "Member")),
            capable(),
            nobody(),
            passed,
        ),
        (
            "a guest",
            both(user(GUEST, "guest", true, "Guest")),
            capable(),
            nobody(),
            passed,
        ),
        (
            "an excluded account",
            both(member(MARCUS)),
            capable(),
            excluding(MARCUS),
            passed,
        ),
        (
            "not in the report",
            both(member(MARCUS)),
            capable(),
            nobody(),
            undecided,
        ),
        (
            "no status",
            both(without(member(MARCUS), "accountEnabled")),
            capable(),
            nobody(),
            undecided,
        ),
        (
            "no user type",
            both(without(member(MARCUS), "userType")),
            capable(),
            nobody(),
            undecided,
        ),
        (
            "no capability",
            both(member(MARCUS)),
            listing(vec![row(PRIYA, true), json!({ "id": MARCUS })], None),
            nobody(),
            undecided,
        ),
        (
            "not capable",
            both(member(MARCUS)),
            listing(vec![row(PRIYA, true), row(MARCUS, false)], None),
            nobody(),
            failed,
        ),
        (
            "no permission or licence",
            both(member(MARCUS)),
            refused(),
            nobody(),
            undecided,
        ),
        (
            "no permission for the user list",
            refused(),
            capable(),
            nobody(),
            undecided,
        ),
        (
            "a report cut short",
            listing(vec![member(PRIYA)], None),
            listing(vec![row(PRIYA, true)], Some(SourceError::PaginationGap)),
            nobody(),
            undecided,
        ),
        (
            "a user list cut short",
            listing(vec![member(PRIYA)], Some(SourceError::RateLimited)),
            capable(),
            nobody(),
            undecided,
        ),
        (
            "nobody left",
            listing(vec![member(PRIYA)], None),
            capable(),
            excluding(PRIYA),
            undecided,
        ),
    ];
    for (case, users, report, settings, expected) in cases {
        let now = chrono::Utc::now();
        let result = users_mfa::result(&config, &users, &report, &settings, now, now);
        assert_eq!(result.outcome(), expected, "{case}");
        let replayed = portable::export(&config.workspace, &result)
            .unwrap()
            .replay_judged([users_mfa::USERS_MFA], &[users_mfa::USERS_MFA_JUDGE])
            .unwrap();
        assert_eq!(replayed.outcome, expected, "{case}");
        if report.gap == Some(SourceError::Refused) {
            let said = result
                .observations()
                .iter()
                .find(|fact| fact.key == "evidence-gap-registration")
                .unwrap();
            assert!(said.detail.contains(rules::AUDIT_LOG));
            assert!(said.detail.contains(rules::REGISTRATION_LICENCE));
        }
        // Only a refused report may be the licence, which lets a member mark the test as not
        // applicable. A refused user list is a missing permission.
        assert_eq!(
            result
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::OutOfLicence),
            report.gap == Some(SourceError::Refused),
            "{case}"
        );
    }
}

#[tokio::test]
async fn the_credential_never_reaches_a_receipt() {
    let config = config(&[PRIYA]);
    let unread = super::run::unread(&config, super::auth::AuthError::Refused);
    let document = serde_json::to_string(&serde_json::json!({
        "check": unread.0.observations(),
        "collection": unread.0.collection(),
        "evidence": unread.1,
    }))
    .unwrap();
    assert!(!document.contains("open-compliance-entra-secret"));
    assert!(!document.contains(config.credentials.client_id()));
    assert_eq!(unread.0.outcome(), Outcome::InsufficientEvidence);
}

#[test]
fn settings_need_a_workspace_tenant_and_one_credential_file() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    let settings = |values: &[(&str, &str)]| {
        let values: HashMap<String, String> = values
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key: &str| values.get(key).cloned()
    };
    let full = [
        ("WORKSPACE", "northwind"),
        ("TENANT_ID", TENANT),
        (
            "ACCOUNTS",
            "0A1B2C3D-1111-4A5B-8C9D-0E1F2A3B4C01, 0a1b2c3d-1111-4a5b-8c9d-0e1f2a3b4c01",
        ),
        ("CLIENT_ID", "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340"),
        ("CLIENT_SECRET_FILE", "/run/secrets/entra"),
    ];
    let loaded = Config::from_settings(&policy, true, settings(&full))
        .unwrap()
        .unwrap();
    assert!(loaded.legacy_accounts_set());
    assert_eq!(loaded.legacy_accounts(), Some(&[PRIYA.to_owned()][..]));
    assert!(
        Config::from_settings(&policy, true, settings(&[]))
            .unwrap()
            .is_none()
    );
    assert!(Config::from_settings(&policy, false, settings(&full)).is_err());
    assert!(Config::from_settings(&demo, true, settings(&full)).is_err());
    let mut both = full.to_vec();
    both.push(("CLIENT_CERTIFICATE_FILE", "/run/secrets/entra.pem"));
    assert!(Config::from_settings(&policy, true, settings(&both)).is_err());

    // OPEN_COMPLIANCE_ENTRA_ACCOUNTS is retired and optional; omitting it or passing "" starts
    // cleanly with legacy_accounts_set == false.
    let no_accounts: Vec<_> = full
        .iter()
        .filter(|(key, _)| *key != "ACCOUNTS")
        .copied()
        .collect();
    let without_accounts = Config::from_settings(&policy, true, settings(&no_accounts))
        .unwrap()
        .unwrap();
    assert!(!without_accounts.legacy_accounts_set());
    assert!(without_accounts.legacy_accounts().is_none());

    let mut empty_accounts = no_accounts.clone();
    empty_accounts.push(("ACCOUNTS", ""));
    let with_empty = Config::from_settings(&policy, true, settings(&empty_accounts))
        .unwrap()
        .unwrap();
    assert!(!with_empty.legacy_accounts_set());
    assert!(with_empty.legacy_accounts().is_none());

    // Malformed, whitespace/comma-only, or partial-valid OPEN_COMPLIANCE_ENTRA_ACCOUNTS never
    // blocks startup when the active settings are valid.
    for bad in [" , ", "not-a-guid"] {
        let mut malformed = no_accounts.clone();
        malformed.push(("ACCOUNTS", bad));
        let parsed = Config::from_settings(&policy, true, settings(&malformed))
            .unwrap_or_else(|err| panic!("retired setting {bad:?} must not fail startup: {err}"))
            .unwrap();
        assert!(parsed.legacy_accounts_set(), "{bad:?}");
        assert!(parsed.legacy_accounts().is_none(), "{bad:?}");
    }
    let mut partial = no_accounts.clone();
    let mixed = format!("{PRIYA}, not-a-guid, {}", MARCUS.to_ascii_uppercase());
    partial.push(("ACCOUNTS", mixed.as_str()));
    let parsed_partial = Config::from_settings(&policy, true, settings(&partial))
        .unwrap()
        .unwrap();
    assert!(parsed_partial.legacy_accounts_set());
    assert_eq!(
        parsed_partial.legacy_accounts(),
        Some(&[PRIYA.to_owned(), MARCUS.to_owned()][..])
    );

    // Setting OPEN_COMPLIANCE_ENTRA_ACCOUNTS alone (valid, malformed, or empty) keeps the
    // connector disabled — even without OIDC or in public demo mode.
    for standalone in [PRIYA, "not-a-guid", ""] {
        assert!(
            Config::from_settings(&policy, true, settings(&[("ACCOUNTS", standalone)]))
                .unwrap()
                .is_none(),
            "{standalone:?}"
        );
        assert!(
            Config::from_settings(&policy, false, settings(&[("ACCOUNTS", standalone)]))
                .unwrap()
                .is_none(),
            "no-oidc {standalone:?}"
        );
        assert!(
            Config::from_settings(&demo, true, settings(&[("ACCOUNTS", standalone)]))
                .unwrap()
                .is_none(),
            "public-demo {standalone:?}"
        );
    }

    // Missing required settings still fail on the actual required setting, never ACCOUNTS.
    let err = Config::from_settings(
        &policy,
        true,
        settings(&[("WORKSPACE", "northwind"), ("ACCOUNTS", "not-a-guid")]),
    )
    .err()
    .unwrap();
    assert!(
        err.to_string().contains("OPEN_COMPLIANCE_ENTRA_TENANT_ID"),
        "{err}"
    );
}

#[test]
fn a_rate_limited_or_timed_out_token_request_is_not_a_refused_credential() {
    use super::auth::{AuthError, token_status};
    use reqwest::StatusCode;
    assert_eq!(
        token_status(StatusCode::TOO_MANY_REQUESTS),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_status(StatusCode::REQUEST_TIMEOUT),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_status(StatusCode::UNAUTHORIZED),
        Err(AuthError::Refused)
    );
    assert_eq!(
        token_status(StatusCode::BAD_REQUEST),
        Err(AuthError::Refused)
    );
    assert_eq!(token_status(StatusCode::OK), Ok(()));
}

/// The enforcement Priya gets from `policy` alone, with security defaults off.
async fn enforcement_under(policy: Value) -> Enforcement {
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (evidence, _) = evaluated(&fetch, &[PRIYA]).await;
    account(&evidence, PRIYA).enforcement
}

#[tokio::test]
async fn a_policy_that_lets_some_sign_ins_through_without_mfa_never_enforces() {
    let with = |path: &[&str], value: Value| {
        let mut policy = admin_policy();
        let mut slot = &mut policy;
        for key in path {
            slot = &mut slot[*key];
        }
        *slot = value;
        policy
    };
    let cases = [
        // A custom authentication strength that satisfies no MFA requirement.
        (
            "single-factor strength",
            with(
                &["grantControls"],
                json!({ "operator": "OR", "builtInControls": [],
                        "authenticationStrength": { "id": "s1", "requirementsSatisfied": "none" } }),
            ),
            Enforcement::NotEnforced,
        ),
        // A strength that does not say what it satisfies proves nothing.
        (
            "strength of unknown requirements",
            with(
                &["grantControls"],
                json!({ "operator": "OR", "builtInControls": [],
                        "authenticationStrength": { "id": "s2" } }),
            ),
            Enforcement::NotDetermined,
        ),
        // Terms of use beside MFA under OR: accepting them is enough.
        (
            "terms of use under OR",
            with(&["grantControls", "termsOfUse"], json!(["tou-1"])),
            Enforcement::NotEnforced,
        ),
        // A custom control beside MFA under OR may or may not be MFA.
        (
            "custom control under OR",
            with(
                &["grantControls", "customAuthenticationFactors"],
                json!(["duo"]),
            ),
            Enforcement::NotDetermined,
        ),
        // Two controls joined by no operator.
        (
            "missing operator",
            with(
                &["grantControls"],
                json!({ "builtInControls": ["mfa", "compliantDevice"] }),
            ),
            Enforcement::NotDetermined,
        ),
        (
            "device filter",
            with(
                &["conditions", "devices"],
                json!({ "deviceFilter": { "mode": "exclude",
                        "rule": "device.isCompliant -eq True" } }),
            ),
            Enforcement::NotDetermined,
        ),
        (
            "authentication flows",
            with(
                &["conditions", "authenticationFlows"],
                json!({ "transferMethods": "deviceCodeFlow" }),
            ),
            Enforcement::NotDetermined,
        ),
        (
            "application filter",
            with(
                &["conditions", "applications", "applicationFilter"],
                json!({ "mode": "exclude", "rule": "CustomSecurityAttribute.tier -eq \"low\"" }),
            ),
            Enforcement::NotDetermined,
        ),
        (
            "insider risk levels",
            with(
                &["conditions", "insiderRiskLevels"],
                json!("minor,moderate"),
            ),
            Enforcement::NotDetermined,
        ),
        (
            "a condition this release does not know",
            with(&["conditions", "agentIdRiskLevels"], json!("high")),
            Enforcement::NotDetermined,
        ),
    ];
    for (case, policy, expected) in cases {
        assert_eq!(enforcement_under(policy).await, expected, "{case}");
    }
    // A strength that satisfies MFA, and MFA under AND, still enforce.
    assert_eq!(
        enforcement_under(with(
            &["grantControls"],
            json!({ "operator": "OR", "builtInControls": [],
                    "authenticationStrength": { "id": "s3", "requirementsSatisfied": "mfa" } }),
        ))
        .await,
        Enforcement::Enforced
    );
    assert_eq!(
        enforcement_under(with(
            &["grantControls"],
            json!({ "operator": "AND", "builtInControls": ["mfa", "compliantDevice"] }),
        ))
        .await,
        Enforcement::Enforced
    );
    // Empty conditions narrow nothing.
    assert_eq!(
        enforcement_under(with(
            &["conditions", "devices"],
            json!({ "includeDevices": [], "excludeDevices": [], "deviceFilter": null }),
        ))
        .await,
        Enforcement::Enforced
    );
}
