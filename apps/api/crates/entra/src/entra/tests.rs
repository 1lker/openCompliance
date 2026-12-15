//! Rule tests on recorded Microsoft Graph answers. No test calls Microsoft.

mod essential_eight;
mod m365;
mod risk_detections;

use open_compliance_core::canonical_json::hex_lower;
use std::{collections::HashMap, sync::Mutex};

use serde_json::{Value, json};

use super::{
    Config, Credentials,
    collect::{self, Held, Scope},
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

/// A tenant where Priya is the sole member role holder, so `config(&[PRIYA])` has a fully
/// confirmed roster with zero differences and `CoverageState::Complete`.
pub(crate) fn single_admin_tenant() -> Recorded {
    let mut recorded = tenant();
    recorded.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN)] })),
    );
    recorded.set(collect::eligible_url(), Ok(json!({ "value": [] })));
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

    // Eligible only: held for capability, but a role-targeted policy covers her only once the
    // role is active.
    let lena = account(&evidence, LENA);
    assert_eq!(lena.roles.len(), 1);
    assert_eq!(lena.roles[0].held, Held::Eligible);
    assert_eq!(lena.capability, Capability::Capable);
    assert_eq!(lena.enforcement, Enforcement::NotDetermined);
    assert_eq!(lena.outcome, AccountOutcome::InsufficientEvidence);

    // Disabled accounts are excluded from both parts; capability and enforcement stay separate.
    assert_eq!(
        (evidence.capability.satisfied, evidence.capability.total),
        (2, 3)
    );
    assert_eq!(
        (evidence.enforcement.satisfied, evidence.enforcement.total),
        (2, 3)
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

    // Leaving Marcus and Lena outside the roster keeps coverage partial with unconfirmed_roster.
    let (unconfirmed, partial) = evaluated(&tenant(), &[PRIYA, INES]).await;
    assert_eq!(partial.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        partial.collection().coverage.state(),
        crate::connector_contract::CoverageState::Partial
    );
    assert_eq!(
        partial.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert_eq!(unconfirmed.differences.len(), 2);

    // Once every member role holder is confirmed, guests and service principals do not block pass.
    let mut clean = tenant();
    clean.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(INES, "user", "Ines Duarte", GLOBAL_ADMIN),
            assignment(GUEST, "user", "Sam Okafor", PRIVILEGED_ROLE_ADMIN),
            assignment(AUTOMATION, "servicePrincipal", "Northwind deploy", GLOBAL_ADMIN)
        ] })),
    );
    clean.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    let (_, passing) = evaluated(&clean, &[PRIYA, INES]).await;
    assert_eq!(passing.outcome(), Outcome::Passed);
}

#[tokio::test]
async fn a_role_targeted_policy_covers_an_eligible_only_administrator_only_once_the_role_is_active()
{
    // Lena is only eligible for a role the policy names: enforcement is not determined.
    let (evidence, check) = evaluated(&tenant(), &[LENA]).await;
    assert_eq!(account(&evidence, LENA).capability, Capability::Capable);
    assert_eq!(
        account(&evidence, LENA).enforcement,
        Enforcement::NotDetermined
    );
    assert_eq!(
        account(&evidence, LENA).policies,
        vec!["Require MFA for administrators".to_owned()]
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // With the same role active she is covered.
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(LENA, "user", "Lena Vogel", PRIVILEGED_ROLE_ADMIN)] })),
    );
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    let (evidence, check) = evaluated(&fetch, &[LENA]).await;
    assert_eq!(account(&evidence, LENA).enforcement, Enforcement::Enforced);
    assert_eq!(check.outcome(), Outcome::Passed);

    // A policy that names her account covers her while she is only eligible.
    let mut policy = admin_policy();
    policy["conditions"]["users"]["includeUsers"] = json!([LENA]);
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": [policy] })));
    let (evidence, _) = evaluated(&fetch, &[LENA]).await;
    assert_eq!(account(&evidence, LENA).enforcement, Enforcement::Enforced);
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
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN)] })),
    );
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));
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

#[tokio::test]
async fn roster_differences_exclusions_and_expiry_control_coverage_without_connection_gap() {
    use chrono::{NaiveDate, TimeZone, Utc};

    use super::roster::{Decisions, RosterExclusion};
    use crate::connector_contract::{
        CoverageState,
        identity_evidence::{Difference, DifferenceKind},
    };

    const NO_ROLE_MEMBER: &str = "0a1b2c3d-9999-4a5b-8c9d-0e1f2a3b4c09";

    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(MARCUS, "user", "Marcus Lee", GLOBAL_ADMIN)
        ] })),
    );
    fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    fetch.set(
        collect::user_url(NO_ROLE_MEMBER),
        Ok(user(NO_ROLE_MEMBER, "Omar Patel", false, "Member")),
    );
    let cfg = config(&[]);
    let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let expiry = NaiveDate::from_ymd_opt(2026, 12, 31).unwrap();

    // 1. Unconfirmed member role holder (Marcus) keeps coverage partial without a connection gap.
    let unconfirmed = Decisions::new(&[PRIYA], Vec::new());
    let snap = collect::snapshot_core_with_roster(&fetch, &cfg, &unconfirmed).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &unconfirmed, at, at);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .iter()
            .all(|reason| !reason.is_connection_gap())
    );
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: MARCUS.to_owned(),
            kind: DifferenceKind::Unexpected,
        }]
    );

    // 2. Unexpired exclusion for Marcus clears the difference and achieves a complete pass.
    let exclusion = RosterExclusion {
        object_id: MARCUS.to_owned(),
        reason: "Break-glass account".to_owned(),
        expires_on: expiry,
    };
    let excluded = Decisions::new(&[PRIYA], vec![exclusion.clone()]);
    let snap = collect::snapshot_core_with_roster(&fetch, &cfg, &excluded).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &excluded, at, at);
    assert_eq!(check.outcome(), Outcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(evidence.differences.is_empty());
    let marcus = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == MARCUS)
        .unwrap();
    assert_eq!(marcus.kind, HolderKind::Excluded);
    assert_eq!(marcus.exclusion.as_ref(), Some(&exclusion));
    assert_eq!(
        marcus.user_principal_name.as_deref(),
        Some("marcus.lee@northwind.example")
    );
    let marcus_obs = check
        .observations()
        .iter()
        .find(|fact| fact.key == format!("holder:{MARCUS}"))
        .unwrap();
    assert_eq!(marcus_obs.label, "Excluded, not evaluated");
    assert!(marcus_obs.detail.contains("2026-12-31"));
    assert!(marcus_obs.detail.contains("Break-glass account"));

    // 3. After the exclusion expires, Marcus reopens an Unexpected difference and partial coverage.
    let after_expiry = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
    let (check, evidence) =
        rules::result_with_roster(&snap, &cfg, &excluded, after_expiry, after_expiry);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: MARCUS.to_owned(),
            kind: DifferenceKind::Unexpected,
        }]
    );
    let marcus = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == MARCUS)
        .unwrap();
    assert_eq!(marcus.kind, HolderKind::NotSelected);
    assert_eq!(marcus.exclusion, None);

    // 4. An active exclusion is listed even when discovery is partial or the account holds no role.
    let mut partial_discovery = tenant();
    partial_discovery.refuse(collect::active_url());
    partial_discovery.refuse(collect::eligible_url());
    let snap = collect::snapshot_core_with_roster(&partial_discovery, &cfg, &excluded).await;
    let (_, evidence) = rules::result_with_roster(&snap, &cfg, &excluded, at, at);
    let marcus = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == MARCUS)
        .unwrap();
    assert_eq!(marcus.kind, HolderKind::Excluded);
    assert!(marcus.roles.is_empty());
    assert_eq!(marcus.display_name.as_deref(), Some("Marcus Lee"));

    // 5. A confirmed roster account that holds no role (even when disabled) raises Removed when
    //    roles were read in full, and does not raise Removed when eligible roles were refused.
    let with_removed = Decisions::new(&[PRIYA, NO_ROLE_MEMBER], vec![exclusion]);
    let snap = collect::snapshot_core_with_roster(&fetch, &cfg, &with_removed).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &with_removed, at, at);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: NO_ROLE_MEMBER.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );

    let mut eligible_refused = fetch;
    eligible_refused.refuse(collect::eligible_url());
    let snap = collect::snapshot_core_with_roster(&eligible_refused, &cfg, &with_removed).await;
    let (_, evidence) = rules::result_with_roster(&snap, &cfg, &with_removed, at, at);
    assert!(evidence.differences.is_empty());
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

#[tokio::test]
async fn a_page_without_a_value_list_or_registration_flags_is_never_read_as_empty_or_incapable() {
    // An eligible listing answered with an object that lists nothing is not an empty listing.
    let mut fetch = tenant();
    fetch.set(collect::eligible_url(), Ok(json!({})));
    let (evidence, check) = evaluated(&fetch, &[LENA]).await;
    assert_eq!(evidence.eligible_assignments, ReadState::Unread);
    assert_eq!(account(&evidence, LENA).excluded, None);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // Nor is a Conditional Access listing whose value is null.
    let mut fetch = tenant();
    fetch.set(collect::policies_url(), Ok(json!({ "value": null })));
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(evidence.conditional_access, ReadState::Unread);
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotDetermined
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // Registration details without the capable flag are not read, not "not capable".
    for body in [
        json!({ "isMfaRegistered": true, "methodsRegistered": ["email"] }),
        json!({ "isMfaRegistered": true, "isMfaCapable": null }),
        json!({ "isMfaCapable": true }),
    ] {
        let mut fetch = tenant();
        fetch.set(collect::registration_url(PRIYA), Ok(body.clone()));
        let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
        let priya = account(&evidence, PRIYA);
        assert_eq!(priya.capability, Capability::NotRead, "{body}");
        assert_eq!(
            priya.outcome,
            AccountOutcome::InsufficientEvidence,
            "{body}"
        );
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence, "{body}");
    }
}

#[tokio::test]
async fn selected_guests_and_service_principals_are_listed_apart_and_never_evaluated() {
    let kinds = |evidence: &rules::Evidence| -> Vec<(String, HolderKind)> {
        evidence
            .other_holders
            .iter()
            .map(|holder| (holder.object_id.clone(), holder.kind))
            .collect()
    };
    // A selected guest is not an evaluated member account.
    let (evidence, _) = evaluated(&tenant(), &[PRIYA, GUEST]).await;
    assert!(
        evidence
            .accounts
            .iter()
            .all(|account| account.object_id != GUEST)
    );
    assert!(kinds(&evidence).contains(&(GUEST.to_owned(), HolderKind::Guest)));
    assert_eq!(evidence.capability.total, 1);

    // A selected service principal is listed as one, not as an account that holds no role.
    let (evidence, _) = evaluated(&tenant(), &[PRIYA, AUTOMATION]).await;
    assert!(
        evidence
            .accounts
            .iter()
            .all(|account| account.object_id != AUTOMATION)
    );
    assert!(kinds(&evidence).contains(&(AUTOMATION.to_owned(), HolderKind::ServicePrincipal)));

    // A service principal that holds a role through a group is listed.
    const GROUP: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(GROUP, "group", "Tier 0 admins", GLOBAL_ADMIN)] })),
    );
    fetch.set(
        collect::members_url(GROUP),
        Ok(json!({ "value": [
            principal(PRIYA, "user", "Priya Shah"),
            principal(AUTOMATION, "servicePrincipal", "Northwind deploy")
        ] })),
    );
    let (evidence, _) = evaluated(&fetch, &[PRIYA]).await;
    let automation = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == AUTOMATION)
        .unwrap();
    assert_eq!(automation.kind, HolderKind::ServicePrincipal);
    assert_eq!(automation.roles[0].held, Held::Group);
}

#[tokio::test]
async fn guests_and_service_principals_in_roster_raise_removed_difference_and_keep_coverage_partial()
 {
    use chrono::{NaiveDate, TimeZone, Utc};

    use super::roster::{Decisions, RosterExclusion};
    use crate::connector_contract::{
        CoverageState,
        identity_evidence::{Difference, DifferenceKind},
    };

    let mut clean = tenant();
    clean.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(GUEST, "user", "Sam Okafor", PRIVILEGED_ROLE_ADMIN),
            assignment(AUTOMATION, "servicePrincipal", "Northwind deploy", GLOBAL_ADMIN)
        ] })),
    );
    clean.set(collect::eligible_url(), Ok(json!({ "value": [] })));

    let cfg = config(&[]);
    let at = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();

    // 1. Role-holding Guest in expected roster: never in evidence.accounts, emits Removed,
    //    keeps coverage Partial (UnconfirmedRoster) so the check never passes.
    let guest_decisions = Decisions::new(&[PRIYA, GUEST], Vec::new());
    let snap = collect::snapshot_core_with_roster(&clean, &cfg, &guest_decisions).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &guest_decisions, at, at);
    assert_eq!(evidence.accounts.len(), 1);
    assert_eq!(evidence.accounts[0].object_id, PRIYA);
    assert_eq!(evidence.capability.total, 1);
    assert_eq!(evidence.enforcement.total, 1);
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: GUEST.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // 2. Role-holding Service Principal in expected roster: same invariant, even when eligible
    //    role listing is refused (roles_read == false).
    let sp_decisions = Decisions::new(&[PRIYA, AUTOMATION], Vec::new());
    let snap = collect::snapshot_core_with_roster(&clean, &cfg, &sp_decisions).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &sp_decisions, at, at);
    assert_eq!(evidence.accounts.len(), 1);
    assert_eq!(evidence.accounts[0].object_id, PRIYA);
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: AUTOMATION.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        check.collection().coverage.reasons(),
        &[CoverageReason::UnconfirmedRoster]
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    let mut partial_roles = tenant();
    partial_roles.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(GUEST, "user", "Sam Okafor", PRIVILEGED_ROLE_ADMIN),
            assignment(AUTOMATION, "servicePrincipal", "Northwind deploy", GLOBAL_ADMIN)
        ] })),
    );
    partial_roles.refuse(collect::eligible_url());
    for (id, decisions) in [(GUEST, &guest_decisions), (AUTOMATION, &sp_decisions)] {
        let snap = collect::snapshot_core_with_roster(&partial_roles, &cfg, decisions).await;
        let (_, evidence) = rules::result_with_roster(&snap, &cfg, decisions, at, at);
        assert!(
            evidence.differences.contains(&Difference {
                user_id: id.to_owned(),
                kind: DifferenceKind::Removed,
            }),
            "{id}: {:?}",
            evidence.differences
        );
    }

    // 3. No-role Guest in expected roster: still listed as Guest and raises Removed.
    let mut no_role_guest = tenant();
    no_role_guest.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN)] })),
    );
    no_role_guest.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    let snap = collect::snapshot_core_with_roster(&no_role_guest, &cfg, &guest_decisions).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &guest_decisions, at, at);
    assert!(evidence.accounts.iter().all(|a| a.object_id != GUEST));
    let guest_holder = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == GUEST)
        .unwrap();
    assert_eq!(guest_holder.kind, HolderKind::Guest);
    assert!(guest_holder.roles.is_empty());
    assert_eq!(
        evidence.differences,
        vec![Difference {
            user_id: GUEST.to_owned(),
            kind: DifferenceKind::Removed,
        }]
    );
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);

    // 4. Guest/SP in expected roster preserves Failed when a selected member fails MFA.
    let mut with_failing = tenant();
    with_failing.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment(MARCUS, "user", "Marcus Lee", GLOBAL_ADMIN),
            assignment(GUEST, "user", "Sam Okafor", PRIVILEGED_ROLE_ADMIN),
            assignment(AUTOMATION, "servicePrincipal", "Northwind deploy", GLOBAL_ADMIN)
        ] })),
    );
    with_failing.set(collect::eligible_url(), Ok(json!({ "value": [] })));
    let failing_decisions = Decisions::new(&[PRIYA, MARCUS, GUEST, AUTOMATION], Vec::new());
    let snap = collect::snapshot_core_with_roster(&with_failing, &cfg, &failing_decisions).await;
    let (check, evidence) = rules::result_with_roster(&snap, &cfg, &failing_decisions, at, at);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
    assert_eq!(
        evidence.differences,
        vec![
            Difference {
                user_id: GUEST.to_owned(),
                kind: DifferenceKind::Removed,
            },
            Difference {
                user_id: AUTOMATION.to_owned(),
                kind: DifferenceKind::Removed,
            },
        ]
    );

    // 5. Manually excluded Guest (with or without a role, active or expired) stays
    //    HolderKind::Guest with exclusion: None, emits Removed, and keeps coverage Partial so it
    //    never turns into HolderKind::Excluded or vanishes on expiry.
    let guest_exclusion = RosterExclusion {
        object_id: GUEST.to_owned(),
        reason: "External consultant".to_owned(),
        expires_on: NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
    };
    let excluded_guest = Decisions::new(&[PRIYA], vec![guest_exclusion]);
    let after_expiry = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
    for (fetch_case, eval_at) in [
        (&clean, at),
        (&no_role_guest, at),
        (&no_role_guest, after_expiry),
    ] {
        let snap = collect::snapshot_core_with_roster(fetch_case, &cfg, &excluded_guest).await;
        let (check, evidence) =
            rules::result_with_roster(&snap, &cfg, &excluded_guest, eval_at, eval_at);
        assert_eq!(evidence.accounts.len(), 1);
        assert_eq!(evidence.accounts[0].object_id, PRIYA);
        let holder = evidence
            .other_holders
            .iter()
            .find(|holder| holder.object_id == GUEST)
            .unwrap();
        assert_eq!(holder.kind, HolderKind::Guest);
        assert_eq!(holder.exclusion, None);
        assert_eq!(
            evidence.differences,
            vec![Difference {
                user_id: GUEST.to_owned(),
                kind: DifferenceKind::Removed,
            }]
        );
        assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::UnconfirmedRoster]
        );
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    }

    // 6. Manually excluded role-holding Service Principal (active or expired) stays
    //    HolderKind::ServicePrincipal with exclusion: None, emits Removed, and keeps coverage
    //    Partial so it never reads as confirmed or cleanly excluded.
    let sp_exclusion = RosterExclusion {
        object_id: AUTOMATION.to_owned(),
        reason: "Deployment automation".to_owned(),
        expires_on: NaiveDate::from_ymd_opt(2026, 12, 31).unwrap(),
    };
    let excluded_sp = Decisions::new(&[PRIYA], vec![sp_exclusion]);
    for eval_at in [at, after_expiry] {
        let snap = collect::snapshot_core_with_roster(&clean, &cfg, &excluded_sp).await;
        let (check, evidence) =
            rules::result_with_roster(&snap, &cfg, &excluded_sp, eval_at, eval_at);
        assert_eq!(evidence.accounts.len(), 1);
        assert_eq!(evidence.accounts[0].object_id, PRIYA);
        let holder = evidence
            .other_holders
            .iter()
            .find(|holder| holder.object_id == AUTOMATION)
            .unwrap();
        assert_eq!(holder.kind, HolderKind::ServicePrincipal);
        assert_eq!(holder.exclusion, None);
        assert_eq!(
            evidence.differences,
            vec![Difference {
                user_id: AUTOMATION.to_owned(),
                kind: DifferenceKind::Removed,
            }]
        );
        assert_eq!(check.collection().coverage.state(), CoverageState::Partial);
        assert_eq!(
            check.collection().coverage.reasons(),
            &[CoverageReason::UnconfirmedRoster]
        );
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    }
}

#[tokio::test]
async fn a_role_read_before_a_later_page_or_group_failed_still_fails_an_incapable_administrator() {
    // Marcus holds Global Administrator on the first page; the second page is rate limited.
    let next = format!("{}&$skiptoken=2", collect::active_url());
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({
            "value": [assignment(MARCUS, "user", "Marcus Lee", GLOBAL_ADMIN)],
            "@odata.nextLink": next,
        })),
    );
    fetch.set(next, Err(SourceError::RateLimited));
    let (evidence, check) = evaluated(&fetch, &[MARCUS]).await;
    assert_eq!(account(&evidence, MARCUS).roles[0].held, Held::Active);
    assert_eq!(account(&evidence, MARCUS).outcome, AccountOutcome::Failed);
    assert_eq!(check.outcome(), Outcome::Failed);
    assert!(
        check
            .collection()
            .coverage
            .reasons()
            .contains(&CoverageReason::RateLimit)
    );

    // Marcus is in role-holding group A; group B could not be read.
    const GROUP_A: &str = "0a1b2c3d-7777-4a5b-8c9d-0e1f2a3b4c07";
    const GROUP_B: &str = "0a1b2c3d-8888-4a5b-8c9d-0e1f2a3b4c08";
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(GROUP_A, "group", "Tier 0 admins", GLOBAL_ADMIN),
            assignment(GROUP_B, "group", "Tier 1 admins", PRIVILEGED_ROLE_ADMIN)
        ] })),
    );
    fetch.set(
        collect::members_url(GROUP_A),
        Ok(json!({ "value": [principal(MARCUS, "user", "Marcus Lee")] })),
    );
    fetch.refuse(collect::members_url(GROUP_B));
    let (evidence, check) = evaluated(&fetch, &[MARCUS]).await;
    assert_eq!(account(&evidence, MARCUS).roles[0].held, Held::Group);
    assert_eq!(check.outcome(), Outcome::Failed);
}

#[test]
fn a_run_that_read_nothing_has_unknown_coverage_and_does_not_blame_a_permission() {
    let config = config(&[PRIYA]);
    for error in [
        super::auth::AuthError::Refused,
        super::auth::AuthError::Unavailable,
        super::auth::AuthError::Unreadable,
    ] {
        let (check, _) = super::run::unread(&config, error);
        assert_eq!(
            check.collection().coverage.state(),
            crate::connector_contract::CoverageState::Unknown,
            "{error:?}"
        );
        let defaults = check
            .observations()
            .iter()
            .find(|fact| fact.key == "security-defaults")
            .unwrap();
        assert!(!defaults.detail.contains(rules::POLICIES), "{error:?}");
    }
}

#[tokio::test]
async fn a_refused_security_defaults_read_names_its_permission_and_a_partial_read_is_partial() {
    let mut fetch = tenant();
    fetch.refuse(collect::security_defaults_url());
    let (_, check) = evaluated(&fetch, &[PRIYA]).await;
    let defaults = check
        .observations()
        .iter()
        .find(|fact| fact.key == "security-defaults")
        .unwrap();
    assert!(defaults.detail.contains(rules::POLICIES));
    assert_eq!(
        check.collection().coverage.state(),
        crate::connector_contract::CoverageState::Partial
    );
}

#[tokio::test]
async fn a_pass_on_partial_coverage_is_described_as_the_insufficient_evidence_it_is_stored_as() {
    // Priya is capable and covered by security defaults, but eligible roles were refused.
    let mut fetch = tenant();
    fetch.set(
        collect::security_defaults_url(),
        Ok(json!({ "isEnabled": true })),
    );
    fetch.refuse(collect::eligible_url());
    let (_, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    let (insufficient, _) = super::run::unread(&config(&[PRIYA]), super::auth::AuthError::Refused);
    assert_eq!(check.description(), insufficient.description());
}

#[tokio::test]
async fn a_role_whose_definition_was_not_read_leaves_a_role_targeted_policy_open() {
    // A custom role's assignment ID is not the template Conditional Access names it by.
    const CUSTOM: &str = "c0ffee00-0000-4000-8000-0000000000aa";
    let mut fetch = tenant();
    fetch.refuse(collect::roles_url());
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Shah", CUSTOM)] })),
    );
    let (evidence, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).enforcement,
        Enforcement::NotDetermined
    );
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn graph_ids_are_checked_before_they_shape_a_request_and_compared_without_case() {
    // A principal ID that is not a GUID never reaches a request path.
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [
            assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN),
            assignment("../../users/elsewhere", "user", "Elsewhere", GLOBAL_ADMIN)
        ] })),
    );
    let (_, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
    assert!(
        fetch
            .requested
            .lock()
            .unwrap()
            .iter()
            .all(|url| !url.contains("elsewhere"))
    );

    // Role definition IDs in another case than the assignment still name the role.
    let mut fetch = tenant();
    fetch.set(
        collect::roles_url(),
        Ok(json!({ "value": [
            { "id": GLOBAL_ADMIN.to_ascii_uppercase(), "displayName": "Global Administrator",
              "templateId": GLOBAL_ADMIN.to_ascii_uppercase() }
        ] })),
    );
    let (evidence, _) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(
        account(&evidence, PRIYA).roles[0].role,
        "Global Administrator"
    );
    assert_eq!(account(&evidence, PRIYA).enforcement, Enforcement::Enforced);
}

/// The portable export of the check, replayed offline as an auditor would.
fn replayed(
    check: &crate::connector_contract::CheckResult,
) -> std::io::Result<crate::connector_contract::portable::Verification> {
    use sha2::{Digest, Sha256};
    let mut record = serde_json::to_value(check).unwrap();
    record.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&record).unwrap());
    crate::connector_contract::portable::Bundle {
        format: crate::connector_contract::portable::FORMAT.into(),
        workspace_id: "northwind".into(),
        check_id: format!("{}-{}", rules::RULE.check_prefix, hex_lower(digest)),
        record,
    }
    .replay([rules::RULE])
}

#[tokio::test]
async fn a_selected_guest_without_a_role_keeps_the_receipt_replayable() {
    let mut fetch = tenant();
    fetch.set(
        collect::active_url(),
        Ok(json!({ "value": [assignment(PRIYA, "user", "Priya Shah", GLOBAL_ADMIN)] })),
    );
    let (evidence, check) = evaluated(&fetch, &[PRIYA, GUEST]).await;
    let guest = evidence
        .other_holders
        .iter()
        .find(|holder| holder.object_id == GUEST)
        .unwrap();
    assert_eq!(guest.kind, HolderKind::Guest);
    assert!(guest.roles.is_empty());
    assert!(
        check
            .observations()
            .iter()
            .all(|fact| !fact.detail.is_empty())
    );
    let verified = replayed(&check).unwrap();
    assert_eq!(verified.outcome, check.outcome());
}

#[tokio::test]
async fn a_scoped_role_puts_the_account_on_the_roster_but_no_role_targeted_policy_covers_it() {
    const USER_ADMIN: &str = "fe930be7-5e62-47db-91af-98c3a49a38b1";
    const UNIT: &str = "/administrativeUnits/7d3f1a52-0c4e-4b8a-9f61-2e5d8c7b4a90";
    let fetch_with = |scope: &str, policies: Vec<Value>| {
        let mut fetch = tenant();
        fetch.set(
            collect::roles_url(),
            Ok(json!({ "value": [
                { "id": USER_ADMIN, "displayName": "User Administrator", "templateId": USER_ADMIN }
            ] })),
        );
        let mut held = assignment(PRIYA, "user", "Priya Shah", USER_ADMIN);
        held["directoryScopeId"] = json!(scope);
        fetch.set(collect::active_url(), Ok(json!({ "value": [held] })));
        fetch.set(collect::eligible_url(), Ok(json!({ "value": [] })));
        fetch.set(collect::policies_url(), Ok(json!({ "value": policies })));
        fetch
    };
    let mut for_role = admin_policy();
    for_role["conditions"]["users"]["includeRoles"] = json!([USER_ADMIN]);

    // Held for the whole tenant, the role-targeted policy covers her.
    let (evidence, tenant_check) =
        evaluated(&fetch_with("/", vec![for_role.clone()]), &[PRIYA]).await;
    assert_eq!(account(&evidence, PRIYA).roles[0].scope, Scope::Tenant);
    assert_eq!(account(&evidence, PRIYA).enforcement, Enforcement::Enforced);
    assert_eq!(tenant_check.outcome(), Outcome::Passed);

    // Scoped to an administrative unit, she is still an administrator on the roster, and the
    // same policy does not cover her: nothing else requires MFA for her.
    let (evidence, scoped_check) =
        evaluated(&fetch_with(UNIT, vec![for_role.clone()]), &[PRIYA]).await;
    let priya = account(&evidence, PRIYA);
    assert_eq!(priya.excluded, None);
    assert_eq!(priya.roles[0].scope, Scope::AdministrativeUnit);
    assert_eq!(priya.capability, Capability::Capable);
    assert_eq!(priya.enforcement, Enforcement::NotEnforced);
    assert!(priya.policies.is_empty());
    assert_eq!(priya.outcome, AccountOutcome::Failed);
    assert_eq!(scoped_check.outcome(), Outcome::Failed);
    // The receipt tells the scoped holding from a tenant-wide one.
    let roles_fact = |check: &crate::connector_contract::CheckResult| {
        check
            .observations()
            .iter()
            .find(|fact| fact.key == format!("account:{PRIYA}:roles"))
            .unwrap()
            .detail
            .clone()
    };
    assert_ne!(roles_fact(&scoped_check), roles_fact(&tenant_check));

    // A policy for all users covers her as it covers any administrator.
    let mut for_everyone = admin_policy();
    for_everyone["conditions"]["users"]["includeRoles"] = json!([]);
    for_everyone["conditions"]["users"]["includeUsers"] = json!(["All"]);
    let (evidence, _) = evaluated(&fetch_with(UNIT, vec![for_role, for_everyone]), &[PRIYA]).await;
    assert_eq!(account(&evidence, PRIYA).enforcement, Enforcement::Enforced);

    // A role scoped to one object is scoped too; an assignment that names no scope is no
    // answer.
    let object = "/0c5d3a1e-9b7f-4e2d-8a6c-1f3b5d7e9a20";
    let (evidence, _) = evaluated(&fetch_with(object, vec![admin_policy()]), &[PRIYA]).await;
    assert_eq!(account(&evidence, PRIYA).roles[0].scope, Scope::Object);
    let mut fetch = fetch_with("/", vec![admin_policy()]);
    let mut unscoped = assignment(PRIYA, "user", "Priya Shah", USER_ADMIN);
    unscoped.as_object_mut().unwrap().remove("directoryScopeId");
    fetch.set(collect::active_url(), Ok(json!({ "value": [unscoped] })));
    let (_, check) = evaluated(&fetch, &[PRIYA]).await;
    assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
}

#[tokio::test]
async fn essential_eight_unset_setting_records_setting_not_set_not_unconfirmed_roster() {
    use crate::{
        connector_contract::CoverageState,
        entra::{
            essential_eight::{
                ACTIVE_DEVICE_WINDOW_DAYS, APPROVED_BACKUP_ADMIN_PRINCIPALS,
                MINIMUM_RETENTION_DAYS, POLICY_REQUIRED_WORKLOADS, RESTORE_REQUIRED_WORKLOADS,
                RESTORE_TEST_INTERVAL_DAYS,
            },
            rules::EssentialEightSettings,
        },
    };

    let fetch = essential_eight::base_tenant_for_e8();
    let unset = essential_eight::run_e8(&fetch, &EssentialEightSettings::defaults()).await;
    let expected: [(usize, &[&str]); 5] = [
        (0, &[APPROVED_BACKUP_ADMIN_PRINCIPALS.key]),
        (1, &[ACTIVE_DEVICE_WINDOW_DAYS.key]),
        (
            2,
            &[POLICY_REQUIRED_WORKLOADS.key, MINIMUM_RETENTION_DAYS.key],
        ),
        (
            3,
            &[
                RESTORE_REQUIRED_WORKLOADS.key,
                RESTORE_TEST_INTERVAL_DAYS.key,
            ],
        ),
        (4, &[ACTIVE_DEVICE_WINDOW_DAYS.key]),
    ];

    for (index, blocking) in expected {
        let check = &unset[index];
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "{}",
            check.collection().rule.id
        );
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Partial,
            "{}",
            check.collection().rule.id
        );
        assert_eq!(
            check.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet],
            "{}",
            check.collection().rule.id
        );
        assert!(
            !check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::UnconfirmedRoster),
            "{}",
            check.collection().rule.id
        );
        assert_eq!(
            check.blocking_settings(),
            blocking,
            "{}",
            check.collection().rule.id
        );
        assert_eq!(
            essential_eight::replay_e8(check).unwrap().outcome,
            Outcome::InsufficientEvidence,
            "{}",
            check.collection().rule.id
        );
    }

    // Setting only optional OS support-date overrides leaves only active_device_window_days blocking.
    let overrides_only =
        EssentialEightSettings::defaults().with_os_support_date_overrides(&["macos:26=2028-09-30"]);
    let window_missing = essential_eight::run_e8(&fetch, &overrides_only).await;
    for index in [1, 4] {
        assert_eq!(
            window_missing[index].outcome(),
            Outcome::InsufficientEvidence
        );
        assert_eq!(
            window_missing[index].collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(
            window_missing[index].blocking_settings(),
            [ACTIVE_DEVICE_WINDOW_DAYS.key]
        );
        assert_eq!(
            essential_eight::replay_e8(&window_missing[index])
                .unwrap()
                .outcome,
            Outcome::InsufficientEvidence
        );
    }
}

#[test]
fn entra_graph_classification_maps_402_400_and_licence_codes_to_refused() {
    use reqwest::StatusCode;

    use super::source::classify_response;

    let licence_codes = [
        "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
        "Authentication_RequestFromUnsupportedUserRole",
        "AadPremiumLicenseRequired",
        "BackupRestoreForbidden",
        "TenantNotEnabledForBackupRestore",
        "LicenseRequired",
        "TenantNotProvisioned",
        "NotAllowed",
    ];

    assert_eq!(
        classify_response(StatusCode::PAYMENT_REQUIRED, None),
        SourceError::Refused
    );
    assert_eq!(
        classify_response(
            StatusCode::PAYMENT_REQUIRED,
            Some(&json!({ "error": { "code": "BillingRequired" } })),
        ),
        SourceError::Refused
    );
    for code in ["NotAllowed", "LicenseRequired", "TenantNotProvisioned"] {
        assert_eq!(
            classify_response(
                StatusCode::BAD_REQUEST,
                Some(&json!({ "error": { "code": code } })),
            ),
            SourceError::Refused,
            "Entra 400 {code} must classify as Refused"
        );
    }
    assert_eq!(
        classify_response(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": { "code": "InvalidFilterClause" } })),
        ),
        SourceError::Unavailable
    );
    for code in licence_codes {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&body)),
            SourceError::Refused,
            "Entra 403 {code} must classify as Refused"
        );
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&body)),
            SourceError::Refused,
            "Entra 404 {code} must classify as Refused"
        );
    }
}
