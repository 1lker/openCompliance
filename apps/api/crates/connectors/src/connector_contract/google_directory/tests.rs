use chrono::{DateTime, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_google_workspace::{
    POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE, Reading, SCOPES, SourceError,
    policy::Policy,
    users::{Parameters, User},
};
use serde_json::json;

use super::{
    ALL_USERS_2SV, ALL_USERS_2SV_CATALOG, ALL_USERS_2SV_V1, BREAK_GLASS_ACCOUNTS,
    ENFORCEMENT_POLICY, ENFORCEMENT_POLICY_CATALOG, ENFORCEMENT_POLICY_V1, EXCLUDED_ACCOUNTS,
    JUDGES, PARAMETERS, Run, SUPER_ADMIN_COUNT, SUPER_ADMIN_COUNT_CATALOG, SUPER_ADMIN_COUNT_V1,
    SUPER_ADMIN_RANGE, UserTestSettings, user_list_results, within_export,
};
use crate::connector_contract::{
    CheckResult, CoverageReason, CoverageState, Outcome, RuleIdentity,
    portable::{self, Bundle, FORMAT},
};
use crate::test_settings::{BODY_LIMIT, Settings, Value};

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

fn user(id: &str, unit: &str, enrolled: bool, suspended: bool, archived: bool) -> User {
    serde_json::from_value(json!({
        "id": id,
        "customerId": "Cfixture",
        "primaryEmail": format!("user-{id}@northwind.example"),
        "name": {"fullName": format!("User {id}")},
        "isAdmin": false,
        "suspended": suspended,
        "archived": archived,
        "isEnrolledIn2Sv": enrolled,
        "isEnforcedIn2Sv": enrolled,
        "orgUnitPath": unit
    }))
    .unwrap()
}

fn granted() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn run(granted: &[String]) -> Run<'_> {
    Run {
        workspace: "northwind",
        customer: "Cfixture",
        granted,
        started_at: at("2026-12-06T10:00:00Z"),
        finished_at: at("2026-12-06T10:00:05Z"),
    }
}

fn reading(users: Vec<User>) -> Reading {
    Reading {
        users: Ok(users),
        policies: Ok(Vec::new()),
    }
}

fn excluding(ids: &[&str]) -> Parameters {
    Parameters::new(ids.iter().map(ToString::to_string).collect()).unwrap()
}

/// The settings an operator saves for `parameters`: each list set, "none" when empty, and the
/// range when it is not the published default.
fn settings_of(parameters: &Parameters) -> UserTestSettings {
    let names = |ids: &std::collections::BTreeSet<String>| Value::Names {
        names: ids.iter().cloned().collect(),
    };
    let mut super_admins = Settings::defaults(PARAMETERS[1].parameters).with(
        BREAK_GLASS_ACCOUNTS.key,
        names(parameters.break_glass_accounts()),
    );
    let range = (parameters.min_super_admins(), parameters.max_super_admins());
    if range
        != (
            Parameters::DEFAULT_MIN_SUPER_ADMINS,
            Parameters::DEFAULT_MAX_SUPER_ADMINS,
        )
    {
        super_admins = super_admins.with(
            SUPER_ADMIN_RANGE.key,
            Value::Range {
                min: range.0 as u16,
                max: range.1 as u16,
            },
        );
    }
    UserTestSettings {
        enrollment: Settings::defaults(PARAMETERS[0].parameters)
            .with(EXCLUDED_ACCOUNTS.key, names(parameters.excluded_accounts())),
        super_admins,
        enforcement: Settings::defaults(PARAMETERS[2].parameters)
            .with(EXCLUDED_ACCOUNTS.key, names(parameters.excluded_accounts())),
    }
}

/// The enrollment result as a run records it, judged with `parameters` as the operator's
/// settings, with the settings and the inputs replay judges again.
fn all_users_result(run: &Run<'_>, reading: &Reading, parameters: &Parameters) -> CheckResult {
    let [result, _, _] = user_list_results(run, reading, &settings_of(parameters));
    result
}

/// The super admin count as a run records it.
fn super_admin_count_result(
    run: &Run<'_>,
    reading: &Reading,
    parameters: &Parameters,
) -> CheckResult {
    let [_, result, _] = user_list_results(run, reading, &settings_of(parameters));
    result
}

/// The enforcement result as a run records it.
fn enforcement_result(run: &Run<'_>, reading: &Reading, parameters: &Parameters) -> CheckResult {
    let [_, _, result] = user_list_results(run, reading, &settings_of(parameters));
    result
}

/// Every Google user list rule version, as the catalogue replays them.
const RULES: [RuleIdentity; 6] = [
    ALL_USERS_2SV,
    ALL_USERS_2SV_V1,
    SUPER_ADMIN_COUNT,
    SUPER_ADMIN_COUNT_V1,
    ENFORCEMENT_POLICY,
    ENFORCEMENT_POLICY_V1,
];

/// The export of a record `document` of `rule`, addressed by the document's digest.
fn exported(rule: RuleIdentity, mut document: serde_json::Value) -> Bundle {
    use sha2::{Digest, Sha256};
    document.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&document).unwrap());
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: format!("{}-{}", rule.check_prefix, hex_lower(digest)),
        record: document,
    }
}

fn check(users: Vec<User>, parameters: &Parameters) -> CheckResult {
    let granted = granted();
    all_users_result(&run(&granted), &reading(users), parameters)
}

/// The exported record of `result`, replayed offline as a reader of the file would.
fn replayed(result: &CheckResult) -> Outcome {
    let bundle = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    };
    bundle.replay_judged(RULES, &JUDGES).unwrap().outcome
}

#[test]
fn a_listing_that_did_not_finish_is_insufficient_evidence_that_names_the_missing_scope() {
    let without_scope: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != READ_SCOPE)
        .map(ToString::to_string)
        .collect();
    let result = all_users_result(
        &run(&without_scope),
        &Reading::unread(SourceError::ScopeDenied),
        &excluding(&[]),
    );
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let gap = &result.observations()[0];
    assert!(gap.detail.contains(READ_SCOPE), "{}", gap.detail);

    let granted = granted();
    for (error, reason) in [
        (SourceError::RateLimited, CoverageReason::RateLimit),
        (SourceError::Unavailable, CoverageReason::SourceUnavailable),
        (
            SourceError::InvalidResponse,
            CoverageReason::SourceUnavailable,
        ),
        (SourceError::ScopeDenied, CoverageReason::MissingPermission),
    ] {
        let result = all_users_result(&run(&granted), &Reading::unread(error), &excluding(&[]));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{error:?}");
        assert_eq!(
            result.collection().coverage.reasons(),
            [reason],
            "{error:?}"
        );
        assert_ne!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
    }
    // With only the role scope granted, the user scope is the one named.
    let role_only: Vec<String> = vec![ROLE_SCOPE.to_owned()];
    let result = all_users_result(
        &run(&role_only),
        &Reading::unread(SourceError::ScopeDenied),
        &excluding(&[]),
    );
    assert!(result.observations()[0].detail.contains(READ_SCOPE));
}

#[test]
fn every_outcome_replays_offline_to_itself_and_an_edited_record_does_not() {
    let passed = check(
        vec![user("1", "/Sales", true, false, false)],
        &excluding(&[]),
    );
    let failed = check(
        vec![user("1", "/Sales", false, false, false)],
        &excluding(&[]),
    );
    let granted = granted();
    let insufficient = all_users_result(
        &run(&granted),
        &Reading::unread(SourceError::Unavailable),
        &excluding(&[]),
    );
    let mixed = check(
        vec![
            user("2", "/Sales", false, false, false),
            user("1", "/Sales", false, false, false),
            user("3", "/Sales", false, true, false),
            user("4", "/Sales", false, false, false),
        ],
        &excluding(&["4"]),
    );
    assert_eq!(
        mixed
            .failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["google-user/1", "google-user/2"]
    );
    assert!(insufficient.failing_resources().is_empty());
    for result in [&passed, &failed, &insufficient, &mixed] {
        assert_eq!(replayed(result), result.outcome());
    }
    let mut record = passed.document().unwrap();
    record["outcome"] = json!("failed");
    let forged = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: passed.check_id().unwrap(),
        record,
    };
    assert!(forged.replay_judged(RULES, &JUDGES).is_err());
    // A pass can only be claimed over a complete listing.
    let mut record = insufficient.document().unwrap();
    record["outcome"] = json!("passed");
    let claimed = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: insufficient.check_id().unwrap(),
        record,
    };
    assert!(claimed.replay_judged(RULES, &JUDGES).is_err());
}

fn admin(id: &str, unit: &str, suspended: bool, last_login: Option<&str>) -> User {
    let mut value = json!({
        "id": id,
        "customerId": "Cfixture",
        "primaryEmail": format!("admin-{id}@northwind.example"),
        "name": {"fullName": format!("Admin {id}")},
        "isAdmin": true,
        "suspended": suspended,
        "archived": false,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": unit
    });
    if let Some(time) = last_login {
        value["lastLoginTime"] = json!(time);
    }
    serde_json::from_value(value).unwrap()
}

fn count(users: Vec<User>, parameters: &Parameters) -> CheckResult {
    let granted = granted();
    super_admin_count_result(&run(&granted), &reading(users), parameters)
}

fn replayed_as(result: &CheckResult, rule: RuleIdentity) -> Outcome {
    let bundle = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    };
    bundle.replay_judged([rule], &JUDGES).unwrap().outcome
}

#[test]
fn the_record_shows_each_counted_account_its_last_sign_in_and_the_break_glass_accounts_left_out() {
    let parameters = Parameters::default()
        .with_break_glass_accounts(vec!["103".into(), "404".into()])
        .unwrap();
    let result = count(
        vec![
            admin("101", "/", false, Some("2026-12-01T09:30:00.000Z")),
            admin("102", "/IT", false, Some("1970-01-01T00:00:00.000Z")),
            admin("103", "/", false, None),
            admin("104", "/", true, None),
        ],
        &parameters,
    );
    assert_eq!(result.outcome(), Outcome::Passed);
    let detail = |key: &str| {
        result
            .observations()
            .iter()
            .find(|fact| fact.key == key)
            .unwrap_or_else(|| panic!("{key} missing"))
            .detail
            .clone()
    };
    assert!(detail("super-admin-101").contains("last signed in 1 Dec 2026"));
    assert!(detail("super-admin-102").contains("never signed in"));
    assert!(detail("break-glass-103").contains("not counted"));
    assert!(detail("break-glass-404").contains("does not contain"));
    assert!(detail("summary").starts_with("2 active super admin accounts are counted"));
    // Only the break-glass account the list contains is left out of the count.
    assert!(
        detail("summary").contains(" 1 break-glass accounts are not counted"),
        "{}",
        detail("summary")
    );
    assert!(
        result
            .observations()
            .iter()
            .all(|fact| fact.key != "super-admin-104"),
        "a suspended super admin is not counted"
    );
}

#[test]
fn a_super_admin_count_over_a_listing_that_did_not_finish_names_the_scope_and_never_passes() {
    let without_scope: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != READ_SCOPE)
        .map(ToString::to_string)
        .collect();
    let missing = super_admin_count_result(
        &run(&without_scope),
        &Reading::unread(SourceError::ScopeDenied),
        &Parameters::default(),
    );
    assert_eq!(missing.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        missing.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert!(missing.observations()[0].detail.contains(READ_SCOPE));
    assert_eq!(
        replayed_as(&missing, SUPER_ADMIN_COUNT),
        Outcome::InsufficientEvidence
    );

    assert_eq!(
        count(vec![], &Parameters::default()).outcome(),
        Outcome::InsufficientEvidence
    );
}

/// A policy of the unit `target`, or of a group in the top unit when `target` starts with
/// `groups/`, shaped as Google returns it.
fn policy(target: &str, from: Option<&str>) -> Policy {
    if target.starts_with("groups/") {
        scoped(target, "orgUnits/root", target, from, 1.0)
    } else {
        scoped(target, &format!("orgUnits/{target}"), "", from, 1.0)
    }
}

/// A policy whose query names `org_unit` and `group` as Google does: a unit's policy has an empty
/// group, and a group's policy names the unit it is scoped to.
fn scoped(name: &str, org_unit: &str, group: &str, from: Option<&str>, order: f64) -> Policy {
    let mut value = json!({});
    if let Some(from) = from {
        value["enforcedFrom"] = json!(from);
    }
    let query = json!({
        "query": format!("target {org_unit} {group}"),
        "orgUnit": org_unit,
        "group": group,
        "sortOrder": order
    });
    serde_json::from_value(json!({
        "name": format!("policies/{name}"),
        "customer": "customers/Cfixture",
        "type": "ADMIN",
        "setting": {"type": "settings/security.two_step_verification_enforcement", "value": value},
        "policyQuery": query
    }))
    .unwrap()
}

fn enforcement(users: Vec<User>, policies: Vec<Policy>) -> CheckResult {
    let granted = granted();
    enforcement_result(
        &run(&granted),
        &Reading {
            users: Ok(users),
            policies: Ok(policies),
        },
        &Parameters::default(),
    )
}

#[test]
fn an_enforced_and_an_unenforced_unit_give_the_stated_outcomes_and_replay_offline() {
    let users = vec![user("1", "/Sales", true, false, false)];
    for (policies, outcome) in [
        (
            vec![policy("root", Some("2026-01-15T00:00:00Z"))],
            Outcome::Passed,
        ),
        (
            vec![
                policy("root", Some("2026-01-15T00:00:00Z")),
                policy("sales", Some("2027-03-01T00:00:00Z")),
            ],
            Outcome::Failed,
        ),
        (
            vec![
                policy("root", Some("2026-01-15T00:00:00Z")),
                policy("groups/contractors", None),
            ],
            Outcome::Failed,
        ),
        // A policy list that shows nothing while every account reports enforcement contradicts
        // itself, so it is not evidence of a pass or a failure.
        (vec![], Outcome::InsufficientEvidence),
    ] {
        let result = enforcement(users.clone(), policies);
        assert_eq!(result.outcome(), outcome);
        assert_eq!(
            result.failing_resources().len(),
            usize::from(outcome == Outcome::Failed)
        );
        assert_eq!(result.collection().rule, ENFORCEMENT_POLICY);
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Complete
        );
        assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), outcome);
    }
    let result = enforcement(
        users,
        vec![
            policy("sales", Some("2027-03-01T00:00:00Z")),
            policy("groups/contractors", None),
        ],
    );
    let detail = |key: &str| {
        result
            .observations()
            .iter()
            .find(|fact| fact.key == key)
            .unwrap_or_else(|| panic!("{key} missing"))
            .detail
            .clone()
    };
    assert!(detail("policy-unit-orgUnits/sales").contains("1 Mar 2027"));
    assert!(
        detail("policy-group-orgUnits/root/groups/contractors")
            .starts_with("Group groups/contractors in orgUnits/root:")
    );
}

#[test]
fn a_policy_read_that_failed_or_was_not_granted_is_insufficient_evidence_naming_the_scope() {
    let users = vec![user("1", "/Sales", true, false, false)];
    let without_policy_scope: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != POLICY_SCOPE)
        .map(ToString::to_string)
        .collect();
    let missing = enforcement_result(
        &run(&without_policy_scope),
        &Reading {
            users: Ok(users.clone()),
            policies: Err(SourceError::ScopeDenied),
        },
        &Parameters::default(),
    );
    assert_eq!(missing.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        missing.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    assert_eq!(
        missing.collection().coverage.state(),
        CoverageState::Partial
    );
    let partial = enforcement_result(
        &run(&without_policy_scope),
        &Reading {
            users: Ok(vec![user("1", "/Sales", false, false, false)]),
            policies: Err(SourceError::ScopeDenied),
        },
        &Parameters::default(),
    );
    assert_eq!(partial.outcome(), Outcome::Failed);
    assert!(partial.failing_resources().is_empty());
    let gap = missing
        .observations()
        .iter()
        .find(|fact| fact.key == "evidence-gap-policies")
        .unwrap();
    assert!(gap.detail.contains(POLICY_SCOPE), "{}", gap.detail);
    assert_eq!(
        replayed_as(&missing, ENFORCEMENT_POLICY),
        Outcome::InsufficientEvidence
    );

    // The scope was granted and Google still refused: the account is not a super administrator.
    let granted = granted();
    let refused = enforcement_result(
        &run(&granted),
        &Reading {
            users: Ok(users),
            policies: Err(SourceError::ScopeDenied),
        },
        &Parameters::default(),
    );
    assert_eq!(refused.outcome(), Outcome::InsufficientEvidence);
    let gap = &refused.observations()[0];
    assert!(
        gap.detail
            .contains("Only a super administrator can read policies"),
        "{}",
        gap.detail
    );

    // Neither list read: both gaps are named, and nothing is known.
    let neither = enforcement_result(
        &run(&granted),
        &Reading::unread(SourceError::RateLimited),
        &Parameters::default(),
    );
    assert_eq!(neither.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        neither.collection().coverage.state(),
        CoverageState::Unknown
    );
    let keys: Vec<&str> = neither
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert!(
        keys.contains(&"evidence-gap-policies") && keys.contains(&"evidence-gap-users"),
        "{keys:?}"
    );
}

fn enforcement_with(granted: &[String], reading: Reading) -> CheckResult {
    enforcement_result(&run(granted), &reading, &Parameters::default())
}

#[test]
fn a_gap_names_a_scope_only_when_google_refused_and_names_the_user_scope_it_refused() {
    // Every scope granted, and Google still refuses the user list.
    let granted = granted();
    let refused = all_users_result(
        &run(&granted),
        &Reading::unread(SourceError::ScopeDenied),
        &excluding(&[]),
    );
    let gap = &refused.observations()[0];
    assert!(gap.detail.contains(READ_SCOPE), "{}", gap.detail);
    assert!(!gap.detail.contains("selected account"), "{}", gap.detail);
    let enforcement = enforcement_with(
        &granted,
        Reading {
            users: Err(SourceError::ScopeDenied),
            policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
        },
    );
    let gap = enforcement
        .observations()
        .iter()
        .find(|fact| fact.key == "evidence-gap-users")
        .unwrap();
    assert!(gap.detail.contains(READ_SCOPE), "{}", gap.detail);

    // A revoked credential has no granted scopes: the gap says the sign-in failed, not that a
    // scope is missing.
    let revoked = all_users_result(
        &run(&[]),
        &Reading::unread(SourceError::Authentication),
        &excluding(&[]),
    );
    let gap = &revoked.observations()[0];
    assert!(!gap.detail.contains(READ_SCOPE), "{}", gap.detail);
    assert_eq!(
        revoked.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    // A connection made before the policy scope existed, when Google is unavailable: the gap
    // reports the outage, not the scope.
    let earlier: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != POLICY_SCOPE)
        .map(ToString::to_string)
        .collect();
    let outage = enforcement_with(&earlier, Reading::unread(SourceError::Unavailable));
    let gap = outage
        .observations()
        .iter()
        .find(|fact| fact.key == "evidence-gap-policies")
        .unwrap();
    assert!(!gap.detail.contains(POLICY_SCOPE), "{}", gap.detail);
    assert_eq!(
        outage.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
}

/// The record of `result` with `edit` applied, addressed again so only the edit is judged.
fn edited(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    let mut document = result.document().unwrap();
    edit(&mut document);
    exported(result.collection().rule, document)
}

/// The recorded setting `key` set to `state`.
fn set_recorded(document: &mut serde_json::Value, key: &str, state: serde_json::Value) {
    let settings = document["settings"].as_array_mut().unwrap();
    let setting = settings
        .iter_mut()
        .find(|setting| setting["key"] == key)
        .unwrap();
    let mut replaced = json!({"key": key, "label": setting["label"].clone()});
    for (name, value) in state.as_object().unwrap() {
        replaced[name] = value.clone();
    }
    *setting = replaced;
}

#[test]
fn replay_refuses_recorded_settings_that_leave_out_a_parameter_or_do_not_fit_it() {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            admin("1001", "/", false, None),
            admin("1002", "/", false, None),
        ]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let results = user_list_results(&run(&granted), &reading, &settings_of(&excluding(&[])));
    for result in &results {
        assert_eq!(result.outcome(), Outcome::Passed);
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::Passed
        );
        let key = result.settings()[0].key.clone();
        for edit in [
            json!({"state": "operator", "value": {"kind": "days", "days": 3}}),
            json!({"state": "operator", "value": {"kind": "names", "names": ["user one"]}}),
        ] {
            let wrong = edited(result, |document| set_recorded(document, &key, edit));
            assert!(wrong.replay_judged(RULES, &JUDGES).is_err(), "{key}");
        }
        let missing = edited(result, |document| {
            document["settings"].as_array_mut().unwrap().remove(0);
        });
        assert!(missing.replay_judged(RULES, &JUDGES).is_err(), "{key}");
    }
    // The range has a published default, so a record never holds it unset.
    let unset_range = edited(&results[1], |document| {
        set_recorded(document, SUPER_ADMIN_RANGE.key, json!({"state": "unset"}));
    });
    assert!(unset_range.replay_judged(RULES, &JUDGES).is_err());
    // A default is only the published one: never a wider range under its source, and never a
    // list, which has no default. An empty list the operator set is recorded as none.
    let wider_default = edited(&results[1], |document| {
        set_recorded(
            document,
            SUPER_ADMIN_RANGE.key,
            json!({"state": "default", "value": {"kind": "range", "min": 1, "max": 99},
                   "source": "CISA SCuBA Google Workspace baseline",
                   "version": "GWS.COMMONCONTROLS.6.2v1"}),
        );
    });
    assert!(wider_default.replay_judged(RULES, &JUDGES).is_err());
    for state in [
        json!({"state": "default", "value": {"kind": "names", "names": []},
               "source": "CISA SCuBA Google Workspace baseline",
               "version": "GWS.COMMONCONTROLS.6.2v1"}),
        json!({"state": "operator", "value": {"kind": "names", "names": []}}),
    ] {
        let list = edited(&results[0], |document| {
            set_recorded(document, EXCLUDED_ACCOUNTS.key, state.clone());
        });
        assert!(list.replay_judged(RULES, &JUDGES).is_err(), "{state}");
    }
}

#[test]
fn replay_refuses_judged_inputs_no_complete_listing_gives() {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            admin("1001", "/", false, None),
            admin("1002", "/", false, None),
        ]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [enrollment, count, enforcement] =
        user_list_results(&run(&granted), &reading, &settings_of(&excluding(&[])));
    let in_force = json!({"targets": 1, "unitPolicy": true, "notInForce": 0, "unreadable": 0});
    let all_enforced = json!({"enforced": 3, "notEnforced": []});
    // Each record claims the outcome its inputs give, with no account excluded and the range 2
    // to 8; only inputs one complete listing could give replay.
    let cases = [
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 3, "notEnrolled": ["2"]}),
            "failed",
            true,
        ),
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 2, "notEnrolled": ["2", "2"]}),
            "failed",
            false,
        ),
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 3, "notEnrolled": ["user one"]}),
            "failed",
            false,
        ),
        (
            &enrollment,
            json!({"listed": 3, "enrolled": 4, "notEnrolled": []}),
            "passed",
            false,
        ),
        (
            &count,
            json!({"listed": 4, "superAdmins": ["1001", "1002", "1003"]}),
            "passed",
            true,
        ),
        (
            &count,
            json!({"listed": 3, "superAdmins": ["1001", "1001"]}),
            "passed",
            false,
        ),
        (
            &count,
            json!({"listed": 3, "superAdmins": ["1001", "user one"]}),
            "passed",
            false,
        ),
        (
            &count,
            json!({"listed": 1, "superAdmins": ["1001", "1002"]}),
            "passed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force, "accounts": {"enforced": 2, "notEnforced": ["2"]}}),
            "failed",
            true,
        ),
        (
            &enforcement,
            json!({"policies": in_force, "accounts": {"enforced": 1, "notEnforced": ["2", "2"]}}),
            "failed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force, "accounts": {"enforced": 2, "notEnforced": ["user one"]}}),
            "failed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force,
                   "accounts": {"enforced": usize::MAX, "notEnforced": ["2"]}}),
            "failed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": {"targets": 0, "unitPolicy": true, "notInForce": 0, "unreadable": 0},
                   "accounts": all_enforced}),
            "insufficient_evidence",
            false,
        ),
        (
            &enforcement,
            json!({"policies": {"targets": 1, "unitPolicy": true, "notInForce": 1, "unreadable": 1},
                   "accounts": all_enforced}),
            "failed",
            false,
        ),
    ];
    for (result, judged, outcome, replays) in cases {
        let rule = result.collection().rule.id;
        let shown = judged.to_string();
        let forged = edited(result, |document| {
            document["judged"] = judged;
            document["outcome"] = json!(outcome);
        });
        assert_eq!(
            forged.replay_judged(RULES, &JUDGES).is_ok(),
            replays,
            "{rule} {shown}"
        );
    }
}

/// How many settings the rule of `result` has.
fn settings_count(result: &CheckResult) -> usize {
    PARAMETERS
        .iter()
        .find(|rule| rule.rule_id == result.collection().rule.id)
        .unwrap()
        .parameters
        .len()
}

/// 96-digit valid Directory user ID prefix (within the 128-byte limit) so ~800 accounts exceed the
/// 64 KiB export limit in both enrollment observations and judged enforcement lists.
const WIDE_USER_ID_PREFIX: &str =
    "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn replay_refuses_impossible_omitted_counts_and_accepts_earlier_second_version_records() {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            admin("1001", "/", false, None),
            admin("1002", "/", false, None),
        ]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [enrollment, _, enforcement] =
        user_list_results(&run(&granted), &reading, &settings_of(&excluding(&[])));

    // Untrimmed records omit the omitted-count fields so earlier record shapes stay unchanged.
    let doc = enrollment.document().unwrap();
    assert!(doc["judged"].get("notEnrolledOmitted").is_none());
    let doc = enforcement.document().unwrap();
    let accounts = &doc["judged"]["accounts"];
    assert!(accounts.get("notEnforcedOmitted").is_none());

    let in_force = json!({"targets": 1, "unitPolicy": true, "notInForce": 0, "unreadable": 0});
    let cases = [
        // Earlier @2 records without omitted fields still replay.
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 3, "notEnrolled": ["2"]}),
            "failed",
            true,
        ),
        (
            &enforcement,
            json!({"policies": in_force, "accounts": {"enforced": 2, "notEnforced": ["2"]}}),
            "failed",
            true,
        ),
        // Consistent omitted counts replay to failed and never to passed.
        (
            &enrollment,
            json!({"listed": 5, "enrolled": 2, "notEnrolled": ["2"], "notEnrolledOmitted": 2}),
            "failed",
            true,
        ),
        (
            &enrollment,
            json!({"listed": 5, "enrolled": 2, "notEnrolled": [], "notEnrolledOmitted": 2}),
            "passed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force,
                   "accounts": {"enforced": 2, "notEnforced": [], "notEnforcedOmitted": 3}}),
            "failed",
            true,
        ),
        (
            &enforcement,
            json!({"policies": in_force,
                   "accounts": {"enforced": 2, "notEnforced": [], "notEnforcedOmitted": 3}}),
            "passed",
            false,
        ),
        // Impossible or overflowing omitted counts are refused.
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 3, "notEnrolled": ["2"], "notEnrolledOmitted": 1}),
            "failed",
            false,
        ),
        (
            &enrollment,
            json!({"listed": 4, "enrolled": 3, "notEnrolled": [],
                   "notEnrolledOmitted": usize::MAX}),
            "failed",
            false,
        ),
        (
            &enrollment,
            json!({"listed": usize::MAX, "enrolled": 0, "notEnrolled": ["2"],
                   "notEnrolledOmitted": usize::MAX}),
            "failed",
            false,
        ),
        (
            &enrollment,
            json!({"listed": 0, "enrolled": 0, "notEnrolled": [], "notEnrolledOmitted": 1}),
            "insufficient_evidence",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force,
                   "accounts": {"enforced": 0, "notEnforced": ["2"],
                                "notEnforcedOmitted": usize::MAX}}),
            "failed",
            false,
        ),
        (
            &enforcement,
            json!({"policies": in_force,
                   "accounts": {"enforced": usize::MAX, "notEnforced": [],
                                "notEnforcedOmitted": 1}}),
            "failed",
            false,
        ),
    ];
    for (result, judged, outcome, replays) in cases {
        let rule = result.collection().rule.id;
        let shown = judged.to_string();
        let forged = edited(result, |document| {
            document["judged"] = judged;
            document["outcome"] = json!(outcome);
        });
        assert_eq!(
            forged.replay_judged(RULES, &JUDGES).is_ok(),
            replays,
            "{rule} {shown}"
        );
    }

    // Excluding every listed failing ID still cannot mask omitted failing accounts.
    let [enrollment_excl, _, enforcement_excl] =
        user_list_results(&run(&granted), &reading, &settings_of(&excluding(&["2"])));
    for (result, judged) in [
        (
            &enrollment_excl,
            json!({"listed": 5, "enrolled": 2, "notEnrolled": ["2"], "notEnrolledOmitted": 2}),
        ),
        (
            &enforcement_excl,
            json!({"policies": in_force,
                   "accounts": {"enforced": 2, "notEnforced": ["2"], "notEnforcedOmitted": 2}}),
        ),
    ] {
        let pass_claim = edited(result, |document| {
            document["judged"] = judged.clone();
            document["outcome"] = json!("passed");
        });
        assert!(pass_claim.replay_judged(RULES, &JUDGES).is_err());
        let fail_claim = edited(result, |document| {
            document["judged"] = judged;
            document["outcome"] = json!("failed");
        });
        assert_eq!(
            fail_claim.replay_judged(RULES, &JUDGES).unwrap().outcome,
            Outcome::Failed
        );
    }
}

/// Verifies `result` matches `expected`, fits within `MAX_BYTES`, passes offline `verify_judged`,
/// and refuses forged outcomes.
fn assert_exports_and_replays(result: &CheckResult, expected: Outcome) {
    assert_eq!(
        result.outcome(),
        expected,
        "{}",
        result.collection().rule.id
    );
    assert!(
        portable::fits("northwind", result),
        "{}",
        result.collection().rule.id
    );
    let bundle = portable::export("northwind", result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    assert!(
        bytes.len() <= open_compliance_google_workspace::portable::MAX_BYTES,
        "{}: {} bytes",
        result.collection().rule.id,
        bytes.len()
    );
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    let verified = portable::verify_judged(bytes.as_slice(), &digest, RULES, &JUDGES).unwrap();
    assert_eq!(
        verified.outcome,
        expected,
        "{}",
        result.collection().rule.id
    );

    for claimed in [
        Outcome::Passed,
        Outcome::Failed,
        Outcome::InsufficientEvidence,
    ] {
        if claimed == expected {
            continue;
        }
        let forged = edited(result, |document| {
            document["outcome"] = json!(claimed.as_str());
        });
        assert!(
            forged.replay_judged(RULES, &JUDGES).is_err(),
            "{} replayed forged {claimed:?}",
            result.collection().rule.id
        );
    }
}

/// The largest list of short Directory user IDs accepted by `EXCLUDED_ACCOUNTS` (`BODY_LIMIT`).
fn largest_valid_excluded_ids() -> Vec<String> {
    static CACHED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let ids = |count: usize| Value::Names {
                names: (0..count).map(|n| format!("u{n:04}")).collect(),
            };
            let counts: Vec<usize> = (1..=BODY_LIMIT).collect();
            let most = counts.partition_point(|count| EXCLUDED_ACCOUNTS.accepts(&ids(*count)));
            (0..most).map(|n| format!("u{n:04}")).collect()
        })
        .clone()
}

#[test]
fn smallest_record_that_cannot_fit_returns_insufficient_evidence_and_replays() {
    let granted = granted();

    // 1. Valid reading & settings on super-admin-count with 800 wide-ID active super admins: even
    //    with every observation trimmed, judged.superAdmins alone exceeds MAX_BYTES.
    let super_admin_users: Vec<User> = (1..=800)
        .map(|n| admin(&format!("{WIDE_USER_ID_PREFIX}{n:05}"), "/", false, None))
        .collect();
    let super_admins_reading = Reading {
        users: Ok(super_admin_users),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [_, super_admins, _] = user_list_results(
        &run(&granted),
        &super_admins_reading,
        &settings_of(&excluding(&[])),
    );
    assert_exports_and_replays(&super_admins, Outcome::InsufficientEvidence);
    let gap = super_admins
        .observations()
        .iter()
        .find(|fact| fact.key == "evidence-gap-export-size")
        .expect("super-admin-count names export size gap");
    assert!(gap.detail.contains("portable export"), "{}", gap.detail);
    assert_eq!(super_admins.settings().len(), settings_count(&super_admins));

    // When the oversized super-admin-count run was also undecided on unset break-glass accounts,
    // export_too_large propagates blockingSettings so the fallback still fits and replays cleanly.
    let [_, super_admins_unset, _] = user_list_results(
        &run(&granted),
        &super_admins_reading,
        &UserTestSettings::defaults(),
    );
    assert_exports_and_replays(&super_admins_unset, Outcome::InsufficientEvidence);
    assert_eq!(
        super_admins_unset.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        super_admins_unset.blocking_settings(),
        [BREAK_GLASS_ACCOUNTS.key]
    );
    assert!(
        super_admins_unset
            .observations()
            .iter()
            .any(|fact| fact.key == "evidence-gap-export-size")
    );

    // 2. Oversized excluded_accounts beyond BODY_LIMIT passed to user_list_results: even at
    //    keeping(0) settings + setting-excluded_accounts + judged exceed MAX_BYTES, so both 2SV
    //    rules degrade to insufficient evidence that fits and replays offline.
    let oversized_ids: Vec<String> = (0..500).map(|n| format!("ex{n:062}")).collect();
    let oversized_value = Value::Names {
        names: oversized_ids.clone(),
    };
    let oversized_settings = UserTestSettings {
        enrollment: Settings::defaults(PARAMETERS[0].parameters)
            .with(EXCLUDED_ACCOUNTS.key, oversized_value.clone()),
        super_admins: Settings::defaults(PARAMETERS[1].parameters),
        enforcement: Settings::defaults(PARAMETERS[2].parameters)
            .with(EXCLUDED_ACCOUNTS.key, oversized_value),
    };
    let mut users: Vec<User> = oversized_ids
        .iter()
        .map(|id| user(id, "/Service", false, false, false))
        .collect();
    users.push(user("1", "/Sales", true, false, false));
    let oversized_reading = Reading {
        users: Ok(users),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [enrollment, _, enforcement] =
        user_list_results(&run(&granted), &oversized_reading, &oversized_settings);
    for result in [&enrollment, &enforcement] {
        assert_exports_and_replays(result, Outcome::InsufficientEvidence);
        let gap = result
            .observations()
            .iter()
            .find(|fact| fact.key == "evidence-gap-export-size")
            .expect("2SV rule names export size gap");
        assert!(gap.detail.contains("portable export"), "{}", gap.detail);
    }

    // 3. Valid conforming excluded_accounts near BODY_LIMIT when even keeping(0) cannot fit (a
    //    non-trimmable observation pushes the smallest form past MAX_BYTES): preserves the
    //    conforming operator settings while returning insufficient evidence that fits and replays.
    let valid_ids = largest_valid_excluded_ids();
    let valid_value = Value::Names { names: valid_ids };
    let valid_settings = UserTestSettings {
        enrollment: Settings::defaults(PARAMETERS[0].parameters)
            .with(EXCLUDED_ACCOUNTS.key, valid_value.clone()),
        super_admins: Settings::defaults(PARAMETERS[1].parameters),
        enforcement: Settings::defaults(PARAMETERS[2].parameters)
            .with(EXCLUDED_ACCOUNTS.key, valid_value),
    };
    let base_reading = Reading {
        users: Ok(vec![user("1", "/Sales", false, false, false)]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [mut enrollment_base, _, mut enforcement_base] =
        user_list_results(&run(&granted), &base_reading, &valid_settings);
    let padding = "x".repeat(open_compliance_google_workspace::portable::MAX_BYTES);
    for base in [&mut enrollment_base, &mut enforcement_base] {
        base.observations
            .iter_mut()
            .find(|fact| fact.key == "summary")
            .unwrap()
            .detail
            .push_str(&padding);
        let fallback = within_export(&run(&granted), base.clone());
        assert_exports_and_replays(&fallback, Outcome::InsufficientEvidence);
        assert_eq!(fallback.settings(), base.settings());
        let gap = fallback
            .observations()
            .iter()
            .find(|fact| fact.key == "evidence-gap-export-size")
            .unwrap();
        assert!(gap.detail.contains("portable export"), "{}", gap.detail);
    }
}

#[test]
fn catalog_descriptions_state_export_limit_trimming() {
    for catalog in [
        &ALL_USERS_2SV_CATALOG,
        &SUPER_ADMIN_COUNT_CATALOG,
        &ENFORCEMENT_POLICY_CATALOG,
    ] {
        let current = &catalog.versions[0];
        assert!(
            !current
                .checks
                .contains("lists every user that is not enrolled")
                && !current.checks.contains("lists every counted account"),
            "{}: {}",
            current.version,
            current.checks
        );
        assert!(
            current.checks.contains("portable export") && current.checks.contains("counted"),
            "{}: {}",
            current.version,
            current.checks
        );
        assert!(
            current.insufficient_when.contains("portable export"),
            "{}: {}",
            current.version,
            current.insufficient_when
        );
    }
}
