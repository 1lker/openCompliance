//! Rule tests on recorded Microsoft Graph answers. No test calls Microsoft.

use std::{collections::HashMap, sync::Mutex};

use serde_json::{Value, json};

use super::{
    Config, Credentials,
    collect::{self, Held},
    rules::{
        self, AccountOutcome, Capability, Enforcement, EnforcementSource, Exclusion, HolderKind,
        ReadState,
    },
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
    Config {
        workspace: "northwind".into(),
        tenant_id: TENANT.into(),
        accounts: {
            let mut accounts: Vec<String> = accounts.iter().map(|id| (*id).to_owned()).collect();
            accounts.sort();
            accounts
        },
        credentials: Credentials::ClientSecret {
            client_id: "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340".into(),
            file: "/nonexistent/open-compliance-entra-secret".into(),
        },
    }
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
    json!({ "principalId": id, "roleDefinitionId": role, "principal": principal(id, kind, name) })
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
async fn each_fixture_account_gets_its_stated_outcome() {
    let (evidence, check) = evaluated(&tenant(), &[PRIYA, MARCUS, INES, LENA]).await;

    let priya = account(&evidence, PRIYA);
    assert_eq!(priya.outcome, AccountOutcome::Passed);
    assert_eq!(priya.capability, Capability::Capable);
    assert_eq!(priya.enforcement, Enforcement::Enforced);
    assert_eq!(
        priya.enforced_by,
        Some(EnforcementSource::ConditionalAccess)
    );
    assert_eq!(priya.roles[0].held, Held::Active);

    let marcus = account(&evidence, MARCUS);
    assert_eq!(marcus.capability, Capability::RegisteredNotCapable);
    assert_eq!(marcus.registered, Some(true));
    assert_eq!(marcus.enforcement, Enforcement::Enforced);
    assert_eq!(marcus.outcome, AccountOutcome::Failed);

    let ines = account(&evidence, INES);
    assert_eq!(ines.excluded, Some(Exclusion::Disabled));
    assert_eq!(ines.outcome, AccountOutcome::Excluded);

    let lena = account(&evidence, LENA);
    assert_eq!(lena.roles.len(), 1);
    assert_eq!(lena.roles[0].held, Held::Eligible);
    assert_eq!(lena.outcome, AccountOutcome::Passed);

    // Disabled accounts are excluded from both parts; capability and enforcement stay separate.
    assert_eq!(
        (evidence.capability.satisfied, evidence.capability.total),
        (2, 3)
    );
    assert_eq!(
        (evidence.enforcement.satisfied, evidence.enforcement.total),
        (3, 3)
    );
    // Guests and service principals with roles are listed separately and not evaluated.
    let kinds: Vec<(String, HolderKind)> = evidence
        .other_holders
        .iter()
        .map(|holder| (holder.object_id.clone(), holder.kind))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (GUEST.to_owned(), HolderKind::Guest),
            (AUTOMATION.to_owned(), HolderKind::ServicePrincipal)
        ]
    );
    assert_eq!(check.outcome(), Outcome::Failed);

    let (_, passing) = evaluated(&tenant(), &[PRIYA, INES, LENA]).await;
    assert_eq!(passing.outcome(), Outcome::Passed);
}

#[tokio::test]
async fn a_tenant_without_the_licence_gets_insufficient_evidence_that_names_it_not_a_fail() {
    let mut fetch = tenant();
    for id in [PRIYA, LENA] {
        fetch.refuse(collect::registration_url(id));
    }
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
}

#[tokio::test]
async fn an_eligible_assignment_is_found_when_granted_and_not_observed_when_refused() {
    let (granted, _) = evaluated(&tenant(), &[LENA]).await;
    assert_eq!(granted.eligible_assignments, ReadState::Read);
    assert_eq!(account(&granted, LENA).roles[0].held, Held::Eligible);

    let mut fetch = tenant();
    fetch.refuse(collect::eligible_url());
    let (refused, check) = evaluated(&fetch, &[LENA]).await;
    assert_eq!(refused.eligible_assignments, ReadState::Refused);
    let lena = account(&refused, LENA);
    assert!(lena.roles.is_empty());
    // Not observed is not the same as holding no role: the account is not excluded.
    assert_eq!(lena.excluded, None);
    assert_eq!(lena.outcome, AccountOutcome::InsufficientEvidence);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    let fact = check
        .observations()
        .iter()
        .find(|fact| fact.key == "eligible-assignments")
        .unwrap();
    assert!(fact.detail.contains(rules::ROLE_ELIGIBILITY));
    assert!(fact.detail.contains(rules::PIM_LICENCE));

    // A policy that leaves out the role Priya is seen to hold may still cover her through an
    // eligible role that was not read, so her enforcement is not determined.
    let mut policy = admin_policy();
    policy["conditions"]["users"]["includeRoles"] = json!([PRIVILEGED_ROLE_ADMIN]);
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (refused, _) = evaluated(&fetch, &[PRIYA]).await;
    let priya = account(&refused, PRIYA);
    assert_eq!(priya.enforcement, Enforcement::NotDetermined);
    assert_eq!(priya.outcome, AccountOutcome::InsufficientEvidence);

    // An account that cannot do MFA does not fail while no role it holds was observed.
    fetch.set(
        collect::registration_url(LENA),
        Ok(registration(false, true, &["email"])),
    );
    let (refused, _) = evaluated(&fetch, &[LENA]).await;
    assert_eq!(
        account(&refused, LENA).outcome,
        AccountOutcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn missing_enforcement_data_never_produces_a_pass() {
    // Conditional Access and security defaults both refused.
    let mut fetch = tenant();
    fetch.refuse(collect::policies_url());
    fetch.refuse(collect::security_defaults_url());
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotDetermined
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // Security defaults unknown and no policy covers the account.
    let mut fetch = tenant();
    fetch.refuse(collect::security_defaults_url());
    fetch.set(collect::policies_url(), Ok(json!({ "value": [] })));
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotDetermined
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // A policy that excludes groups leaves it open whether it applies.
    let mut policy = admin_policy();
    policy["conditions"]["users"]["excludeGroups"] =
        json!(["d0e1f2a3-0000-4000-8000-00000000000f"]);
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotDetermined
    );
    // The receipt names the policy that left it open.
    assert_eq!(
        account(&evidence, PRIYA).policies,
        vec!["Require MFA for administrators".to_owned()]
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // A policy in report-only mode does not enforce.
    let mut policy = admin_policy();
    policy["state"] = json!("enabledForReportingButNotEnforced");
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotEnforced
    );
    assert_eq!(check.outcome(), Outcome::Failed);

    // MFA beside another control under OR is not required on its own.
    let mut policy = admin_policy();
    policy["grantControls"]["builtInControls"] = json!(["mfa", "compliantDevice"]);
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (evidence, _) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotEnforced
    );

    // Security defaults on enforce MFA for every account.
    let mut fetch = tenant();
    fetch.set(
        collect::security_defaults_url(),
        Ok(json!({ "isEnabled": true })),
    );
    fetch.set(collect::policies_url(), Ok(json!({ "value": [] })));
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforced_by,
        Some(EnforcementSource::SecurityDefaults)
    );
    assert_eq!(check.outcome(), Outcome::Passed);
}

#[tokio::test]
async fn a_role_held_through_a_group_is_found_and_an_unexpanded_group_is_not_a_pass() {
    const GROUP: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(GROUP, "group", "Tier 0 admins", GLOBAL_ADMIN)] })),
    );
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    fetch.set(
        collect::members_url(&GROUP.to_ascii_lowercase()),
        Ok(json!({ "value": [principal(PRIYA, "user", "Priya Shah")] })),
    );
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(account(&evidence, PRIYA).roles[0].held, Held::Group);
    assert_eq!(check.outcome(), Outcome::Passed);

    fetch.refuse(collect::members_url(&GROUP.to_ascii_lowercase()));
    let (_, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn every_fact_of_the_receipt_carries_its_observation_time() {
    let (evidence, check) = evaluated(&tenant(), &[PRIYA, MARCUS]).await;
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    for id in [PRIYA, MARCUS] {
        for fact in ["enabled", "roles", "registration", "enforcement"] {
            assert!(keys.contains(&format!("account:{id}:{fact}").as_str()));
        }
    }
    let priya = account(&evidence, PRIYA);
    let registration = check
        .observations()
        .iter()
        .find(|fact| fact.key == format!("account:{PRIYA}:registration"))
        .unwrap();
    assert_eq!(registration.observed_at, priya.registration_observed_at);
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
fn settings_need_a_workspace_tenant_accounts_and_one_credential_file() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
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
    assert_eq!(loaded.accounts, vec![PRIYA.to_owned()]);
    assert!(
        Config::from_settings(&policy, true, settings(&[]))
            .unwrap()
            .is_none()
    );
    assert!(Config::from_settings(&policy, false, settings(&full)).is_err());
    let mut both = full.to_vec();
    both.push(("CLIENT_CERTIFICATE_FILE", "/run/secrets/entra.pem"));
    assert!(Config::from_settings(&policy, true, settings(&both)).is_err());
    let no_accounts: Vec<_> = full
        .iter()
        .filter(|(key, _)| *key != "ACCOUNTS")
        .copied()
        .collect();
    assert!(Config::from_settings(&policy, true, settings(&no_accounts)).is_err());
}

#[tokio::test]
async fn a_next_link_that_cannot_be_followed_is_a_gap_never_the_last_page() {
    for next in [
        json!(42),
        json!(""),
        json!("/roleManagement/directory/roleAssignments?$skiptoken=2"),
        json!("https://graph.example.com/v1.0/roleManagement/directory/roleAssignments"),
        json!(collect::active_url()),
    ] {
        let mut fetch = tenant();
        fetch.set(
            collect::active_url(),
            Ok(json!({
                "value": [assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN)],
                "@odata.nextLink": next,
            })),
        );
        let (_, check) = evaluated(&fetch, &[PRIYA]).await;
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{next}");
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::PaginationGap),
            "{next}"
        );
    }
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

#[test]
fn a_run_without_a_token_reports_no_read_as_refused_for_a_permission_or_licence() {
    let config = config(&[PRIYA]);
    let (check, evidence) = super::run::unread(&config, super::auth::AuthError::Refused);
    for state in [
        evidence.eligible_assignments,
        evidence.registration_details,
        evidence.conditional_access,
    ] {
        assert_eq!(state, ReadState::Unread);
    }
    let reasons = check.collection().coverage.reasons();
    assert!(reasons.contains(&CoverageReason::MissingPermission));
    assert!(!reasons.contains(&CoverageReason::OutOfLicence));
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
}
