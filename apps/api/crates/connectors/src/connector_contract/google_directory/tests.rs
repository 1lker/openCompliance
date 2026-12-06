use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    POLICY_SCOPE, READ_SCOPE, ROLE_SCOPE, Reading, SCOPES, SourceError,
    policy::Policy,
    users::{Parameters, User},
};
use serde_json::json;

use super::{
    ALL_USERS_2SV, ENFORCEMENT_POLICY, Run, SUPER_ADMIN_COUNT, all_users_result,
    enforcement_result, super_admin_count_result,
};
use crate::connector_contract::{
    CheckResult, CoverageReason, CoverageState, Outcome,
    portable::{Bundle, FORMAT},
};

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
    bundle.replay([ALL_USERS_2SV]).unwrap().outcome
}

#[test]
fn an_enrolled_user_a_user_not_enrolled_a_suspended_one_and_an_excluded_one_give_the_stated_outcomes()
 {
    let enrolled = check(
        vec![user("1", "/Sales", true, false, false)],
        &excluding(&[]),
    );
    assert_eq!(enrolled.outcome(), Outcome::Passed);
    assert_eq!(
        enrolled.collection().coverage.state(),
        CoverageState::Complete
    );

    let missing = check(
        vec![
            user("1", "/Sales", true, false, false),
            user("2", "/Sales", false, false, false),
        ],
        &excluding(&[]),
    );
    assert_eq!(missing.outcome(), Outcome::Failed);
    let keys: Vec<&str> = missing
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert!(keys.contains(&"user-2"), "{keys:?}");
    assert!(
        !keys.contains(&"user-1"),
        "a user that passes is counted, not listed"
    );

    let suspended = check(
        vec![
            user("1", "/Sales", true, false, false),
            user("2", "/Sales", false, true, false),
            user("3", "/Sales", false, false, true),
        ],
        &excluding(&[]),
    );
    assert_eq!(suspended.outcome(), Outcome::Passed);
    assert!(
        suspended
            .observations()
            .iter()
            .any(|fact| fact.key == "summary" && fact.detail.contains("1 suspended, 1 archived")),
        "{:?}",
        suspended.observations()
    );

    let excluded = check(
        vec![
            user("1", "/Sales", true, false, false),
            user("2", "/Service", false, false, false),
        ],
        &excluding(&["2", "404"]),
    );
    assert_eq!(excluded.outcome(), Outcome::Passed);
    let keys: Vec<&str> = excluded
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert!(
        keys.contains(&"excluded-2") && keys.contains(&"excluded-404"),
        "{keys:?}"
    );
}

#[test]
fn each_organizational_unit_is_counted_and_the_result_is_pinned_to_its_rule_and_the_customer() {
    let result = check(
        vec![
            user("1", "/Sales", true, false, false),
            user("2", "/Sales", true, false, false),
            user("3", "/Engineering", true, false, false),
        ],
        &excluding(&[]),
    );
    assert_eq!(result.collection().rule, ALL_USERS_2SV);
    assert_eq!(result.collection().target.id, "Cfixture");
    assert!(
        result
            .check_id()
            .unwrap()
            .starts_with("google-all-users-2sv-")
    );
    let unit = |key: &str| {
        result
            .observations()
            .iter()
            .find(|fact| fact.key == key)
            .unwrap()
            .detail
            .clone()
    };
    assert!(unit("unit-/Sales").starts_with("2 of 2 active users in /Sales"));
    assert!(unit("unit-/Engineering").starts_with("1 of 1 active users in /Engineering"));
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
fn an_empty_listing_or_one_with_nobody_to_judge_is_never_a_pass() {
    assert_eq!(
        check(vec![], &excluding(&[])).outcome(),
        Outcome::InsufficientEvidence
    );
    let nobody = check(
        vec![user("1", "/Sales", true, true, false)],
        &excluding(&[]),
    );
    assert_eq!(nobody.outcome(), Outcome::InsufficientEvidence);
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
    for result in [&passed, &failed, &insufficient] {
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
    assert!(forged.replay([ALL_USERS_2SV]).is_err());
    // A pass can only be claimed over a complete listing.
    let mut record = insufficient.document().unwrap();
    record["outcome"] = json!("passed");
    let claimed = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: insufficient.check_id().unwrap(),
        record,
    };
    assert!(claimed.replay([ALL_USERS_2SV]).is_err());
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

#[test]
fn super_admin_counts_below_inside_and_above_the_range_give_the_stated_outcomes() {
    let range = Parameters::default().with_super_admin_limits(2, 3).unwrap();
    let admins = |n: usize| -> Vec<User> {
        (0..n)
            .map(|n| {
                admin(
                    &format!("10{n}"),
                    "/",
                    false,
                    Some("2026-12-01T09:30:00.000Z"),
                )
            })
            .collect()
    };
    for (n, outcome) in [
        (1, Outcome::Failed),
        (2, Outcome::Passed),
        (3, Outcome::Passed),
        (4, Outcome::Failed),
    ] {
        let result = count(admins(n), &range);
        assert_eq!(result.outcome(), outcome, "{n} super admins");
        assert_eq!(result.collection().rule, SUPER_ADMIN_COUNT);
        assert_eq!(replayed_as(&result, SUPER_ADMIN_COUNT), outcome);
        let listed = result
            .observations()
            .iter()
            .filter(|fact| fact.key.starts_with("super-admin-"))
            .count();
        assert_eq!(listed, n, "every counted super admin is listed");
    }
}

fn replayed_as(result: &CheckResult, rule: crate::connector_contract::RuleIdentity) -> Outcome {
    let bundle = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: "northwind".to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    };
    bundle.replay([rule]).unwrap().outcome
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
fn an_account_that_reports_no_enforcement_fails_the_rule_and_is_named_by_its_unit() {
    let mut off = user("2", "/Warehouse", true, false, false);
    off.enforced = false;
    let result = enforcement(
        vec![user("1", "/Sales", true, false, false), off],
        vec![policy("root", Some("2026-01-15T00:00:00Z"))],
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    let unit = result
        .observations()
        .iter()
        .find(|fact| fact.key == "unit-/Warehouse")
        .expect("the unit is named");
    assert!(
        unit.detail
            .starts_with("1 of 1 active users in /Warehouse do not have")
    );

    // No policy at all is Google's default, not enforced, and fails when an account shows it.
    let mut off = user("3", "/Warehouse", true, false, false);
    off.enforced = false;
    let result = enforcement(vec![off], vec![]);
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), Outcome::Failed);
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

#[test]
fn a_user_list_that_failed_cannot_pass_the_rule_but_cannot_hide_a_policy_that_is_not_in_force() {
    let granted = granted();
    let judge = |policies: Vec<Policy>| {
        enforcement_result(
            &run(&granted),
            &Reading {
                users: Err(SourceError::Unavailable),
                policies: Ok(policies),
            },
            &Parameters::default(),
        )
    };
    let enforced = judge(vec![policy("root", Some("2026-01-15T00:00:00Z"))]);
    assert_eq!(enforced.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        enforced.collection().coverage.state(),
        CoverageState::Partial
    );
    let off = judge(vec![policy("root", Some("2027-03-01T00:00:00Z"))]);
    assert_eq!(off.outcome(), Outcome::Failed);
    assert_eq!(replayed_as(&off, ENFORCEMENT_POLICY), Outcome::Failed);
}

fn enforcement_with(granted: &[String], reading: Reading) -> CheckResult {
    enforcement_result(&run(granted), &reading, &Parameters::default())
}

#[test]
fn a_group_policy_is_recorded_within_its_unit_and_no_two_policies_share_a_record_key() {
    let users = vec![user("1", "/", true, false, false)];
    // A policy whose query names no single unit or group, with the text of a unit's ID.
    let query: Policy = serde_json::from_value(json!({
        "name": "policies/query",
        "customer": "customers/Cfixture",
        "type": "ADMIN",
        "setting": {
            "type": "settings/security.two_step_verification_enforcement",
            "value": {"enforcedFrom": "2026-01-15T00:00:00Z"}
        },
        "policyQuery": {"query": "orgUnits/root", "orgUnit": "", "group": "", "sortOrder": 1.0}
    }))
    .unwrap();
    let policies = vec![
        scoped(
            "root",
            "orgUnits/root",
            "",
            Some("2026-01-15T00:00:00Z"),
            201.0,
        ),
        scoped(
            "contractors",
            "orgUnits/root",
            "groups/contractors",
            None,
            399.00013,
        ),
        scoped(
            "staff",
            "orgUnits/root",
            "groups/staff",
            Some("2026-01-15T00:00:00Z"),
            399.00027,
        ),
        scoped(
            "staff-a",
            "orgUnits/a",
            "groups/staff",
            Some("2026-01-15T00:00:00Z"),
            399.1,
        ),
        query,
    ];
    let result = enforcement(users, policies);
    // The group without enforcement is not hidden by its unit or by the other group.
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), Outcome::Failed);
    let keys: Vec<&str> = result
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    let unique: std::collections::BTreeSet<&str> = keys.iter().copied().collect();
    assert_eq!(unique.len(), keys.len(), "{keys:?}");
    assert_eq!(
        keys.iter().filter(|key| key.starts_with("policy-")).count(),
        5,
        "{keys:?}"
    );
    let contractors = result
        .observations()
        .iter()
        .find(|fact| {
            fact.detail
                .starts_with("Group groups/contractors in orgUnits/root")
        })
        .expect("the group is named with its unit");
    assert!(contractors.detail.contains("off"), "{}", contractors.detail);
}

#[test]
fn a_start_time_at_the_start_of_1970_fails_the_rule_and_replays() {
    let users = vec![user("1", "/Sales", true, false, false)];
    let result = enforcement(
        users,
        vec![
            policy("root", Some("2026-01-15T00:00:00Z")),
            policy("empty", Some("1970-01-01T00:00:00Z")),
        ],
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), Outcome::Failed);
    let unit = result
        .observations()
        .iter()
        .find(|fact| fact.key == "policy-unit-orgUnits/empty")
        .unwrap();
    assert!(!unit.detail.contains("in force"), "{}", unit.detail);
}

#[test]
fn group_policies_without_a_unit_policy_fail_and_say_so() {
    let users = vec![
        user("1", "/Sales", true, false, false),
        user("2", "/Eng", true, false, false),
    ];
    let result = enforcement(
        users,
        vec![scoped(
            "staff",
            "orgUnits/root",
            "groups/staff",
            Some("2026-01-15T00:00:00Z"),
            399.0,
        )],
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), Outcome::Failed);
    assert!(
        result
            .observations()
            .iter()
            .any(|fact| fact.key == "no-unit-policy"),
        "{:?}",
        result.observations()
    );
}

#[test]
fn a_policy_list_that_failed_does_not_hide_an_account_without_enforcement() {
    let mut off = user("2", "/Warehouse", true, false, false);
    off.enforced = false;
    let granted = granted();
    for error in [
        SourceError::RateLimited,
        SourceError::Unavailable,
        SourceError::ScopeDenied,
    ] {
        let result = enforcement_with(
            &granted,
            Reading {
                users: Ok(vec![user("1", "/Sales", true, false, false), off.clone()]),
                policies: Err(error),
            },
        );
        assert_eq!(result.outcome(), Outcome::Failed, "{error:?}");
        assert_eq!(
            result.collection().coverage.state(),
            CoverageState::Partial,
            "{error:?}"
        );
        assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), Outcome::Failed);
        let keys: Vec<&str> = result
            .observations()
            .iter()
            .map(|fact| fact.key.as_str())
            .collect();
        assert!(
            keys.contains(&"evidence-gap-policies") && keys.contains(&"unit-/Warehouse"),
            "{keys:?}"
        );
        // Every account enforced: the unread policies leave the rule undecided, never passed.
        let result = enforcement_with(
            &granted,
            Reading {
                users: Ok(vec![user("1", "/Sales", true, false, false)]),
                policies: Err(error),
            },
        );
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    }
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
