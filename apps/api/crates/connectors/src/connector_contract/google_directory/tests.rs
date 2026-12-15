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
fn enforcement_with_unread_policies_summary_is_capitalized_without_default_count() {
    let enforced_user = user("1", "/Sales", true, false, false);
    let mut unenforced_user = user("2", "/Warehouse", true, false, false);
    unenforced_user.enforced = false;
    let without_policy_scope: Vec<String> = SCOPES
        .iter()
        .filter(|scope| **scope != POLICY_SCOPE)
        .map(ToString::to_string)
        .collect();

    for (scopes, users, expected_outcome) in [
        (
            without_policy_scope.as_slice(),
            vec![enforced_user.clone()],
            Outcome::InsufficientEvidence,
        ),
        (
            &granted()[..],
            vec![enforced_user, unenforced_user],
            Outcome::Failed,
        ),
    ] {
        let result = enforcement_result(
            &run(scopes),
            &Reading {
                users: Ok(users),
                policies: Err(SourceError::ScopeDenied),
            },
            &Parameters::default(),
        );
        assert_eq!(result.outcome(), expected_outcome);
        assert_eq!(replayed_as(&result, ENFORCEMENT_POLICY), expected_outcome);
        let summary = result
            .observations()
            .iter()
            .find(|fact| fact.key == "summary")
            .expect("summary observation");
        assert!(
            summary
                .detail
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase()),
            "summary must start with a capital letter: {}",
            summary.detail
        );
        assert!(
            !summary
                .detail
                .to_ascii_lowercase()
                .contains("default polic"),
            "unread policy list must not report a default policy count: {}",
            summary.detail
        );
        assert_eq!(
            summary.source,
            super::SOURCE,
            "summary source must match the user list that was actually read"
        );
        assert_ne!(summary.source, super::POLICY_SOURCE);
    }
}

#[test]
fn enforcement_with_both_lists_unread_says_enforcement_could_not_be_judged() {
    let granted = granted();
    for error in [SourceError::RateLimited, SourceError::Authentication] {
        let result = enforcement_result(
            &run(&granted),
            &Reading::unread(error),
            &Parameters::default(),
        );
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            replayed_as(&result, ENFORCEMENT_POLICY),
            Outcome::InsufficientEvidence
        );
        assert!(
            result
                .description()
                .to_ascii_lowercase()
                .contains("could not be judged"),
            "description must say enforcement could not be judged: {}",
            result.description()
        );
        assert!(
            !result
                .description()
                .to_ascii_lowercase()
                .contains("of the accounts"),
            "description must not read as if accounts were judged: {}",
            result.description()
        );
        let summary = result
            .observations()
            .iter()
            .find(|fact| fact.key == "summary")
            .expect("summary observation");
        assert!(
            summary
                .detail
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_uppercase()),
            "summary must start with a capital letter: {}",
            summary.detail
        );
        assert!(
            summary
                .detail
                .to_ascii_lowercase()
                .contains("could not be judged"),
            "summary must say enforcement could not be judged: {}",
            summary.detail
        );
        assert!(
            !summary
                .detail
                .to_ascii_lowercase()
                .contains("default polic"),
            "summary must not report a default policy count: {}",
            summary.detail
        );
        assert_ne!(summary.source, super::POLICY_SOURCE);
        assert_ne!(summary.source, super::SOURCE);
    }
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
fn a_first_version_record_without_settings_or_judged_inputs_still_replays_and_a_second_version_one_does_not()
 {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            admin("1001", "/", false, None),
        ]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let first = [
        (
            super::all_users_result(&run(&granted), &reading, &excluding(&[])),
            ALL_USERS_2SV_V1,
        ),
        (
            super::super_admin_count_result(&run(&granted), &reading, &excluding(&[])),
            SUPER_ADMIN_COUNT_V1,
        ),
        (
            super::enforcement_result(&run(&granted), &reading, &excluding(&[])),
            ENFORCEMENT_POLICY_V1,
        ),
    ];
    for (result, version) in &first {
        // As recorded before the settings moved to the test's page: no settings, no inputs.
        let mut document = result.document().unwrap();
        assert!(document.get("judged").is_none() && document.get("settings").is_none());
        document["rule"]["version"] = json!(version.version);
        let verified = exported(*version, document)
            .replay_judged(RULES, &JUDGES)
            .unwrap();
        assert_eq!(verified.outcome, result.outcome(), "{}", version.version);
        // The same record under the second version has no inputs to judge again.
        assert!(
            exported(result.collection().rule, result.document().unwrap())
                .replay_judged(RULES, &JUDGES)
                .is_err(),
            "{}",
            version.version
        );
    }
    // A first version record that claims judged inputs proves nothing and does not replay.
    let (result, version) = &first[0];
    let mut document = result.document().unwrap();
    document["rule"]["version"] = json!(version.version);
    document["judged"] = json!({"listed": 1, "enrolled": 1, "notEnrolled": []});
    assert!(
        exported(*version, document)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );
}

#[test]
fn replay_applies_the_recorded_lists_to_what_the_rule_judged_before_leaving_them_out() {
    // The service account 5005 is not enrolled and has no enforcement; the operator excludes it.
    let users = vec![
        user("1", "/Sales", true, false, false),
        user("5005", "/Service accounts", false, false, false),
    ];
    let granted = granted();
    let reading = Reading {
        users: Ok(users),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let enrollment = all_users_result(&run(&granted), &reading, &excluding(&["5005"]));
    let enforcement = enforcement_result(&run(&granted), &reading, &excluding(&["5005"]));
    for result in [&enrollment, &enforcement] {
        assert_eq!(result.outcome(), Outcome::Passed);
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::Passed
        );
        // The same inputs judged with no account excluded fail, so the pass does not replay.
        let none = edited(result, |document| {
            set_recorded(document, EXCLUDED_ACCOUNTS.key, json!({"state": "none"}));
        });
        assert!(none.replay_judged(RULES, &JUDGES).is_err());
    }

    // Three active super admins, one of them the break-glass account, in a range of two to two.
    let admins = Reading {
        users: Ok(vec![
            admin("1001", "/", false, None),
            admin("1002", "/", false, None),
            admin("1003", "/", false, None),
        ]),
        policies: Ok(Vec::new()),
    };
    let parameters = Parameters::default()
        .with_break_glass_accounts(vec!["1003".to_owned()])
        .unwrap()
        .with_super_admin_limits(2, 2)
        .unwrap();
    let count = super_admin_count_result(&run(&granted), &admins, &parameters);
    assert_eq!(count.outcome(), Outcome::Passed);
    assert_eq!(replayed_as(&count, SUPER_ADMIN_COUNT), Outcome::Passed);
    let counted_all = edited(&count, |document| {
        set_recorded(document, BREAK_GLASS_ACCOUNTS.key, json!({"state": "none"}));
    });
    assert!(counted_all.replay_judged(RULES, &JUDGES).is_err());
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

/// The three results of `reading` judged with nothing set.
fn unset(reading: &Reading) -> [CheckResult; 3] {
    let granted = granted();
    user_list_results(&run(&granted), reading, &UserTestSettings::defaults())
}

#[test]
fn an_unset_list_leaves_undecided_only_the_verdicts_that_depend_on_it() {
    let in_force = || vec![policy("root", Some("2026-01-15T00:00:00Z"))];
    // Everyone enrolled and enforced: no excluded account could change a pass.
    let [enrollment, _, enforcement] = unset(&Reading {
        users: Ok(vec![user("1", "/Sales", true, false, false)]),
        policies: Ok(in_force()),
    });
    for result in [&enrollment, &enforcement] {
        assert_eq!(result.outcome(), Outcome::Passed);
        assert!(result.blocking_settings().is_empty());
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::Passed
        );
    }
    // An account not enrolled and without enforcement could be one the operator excludes.
    let [enrollment, _, enforcement] = unset(&Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            user("2", "/Sales", false, false, false),
        ]),
        policies: Ok(in_force()),
    });
    for result in [&enrollment, &enforcement] {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SettingNotSet]
        );
        assert_eq!(result.blocking_settings(), [EXCLUDED_ACCOUNTS.key]);
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == "setting-missing")
        );
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::InsufficientEvidence
        );
    }
    // A unit whose enforcement is off fails whatever the operator excludes.
    let [_, _, enforcement] = unset(&Reading {
        users: Ok(vec![user("2", "/Sales", false, false, false)]),
        policies: Ok(vec![policy("root", None)]),
    });
    assert_eq!(enforcement.outcome(), Outcome::Failed);
    assert!(enforcement.blocking_settings().is_empty());
    assert_eq!(
        replayed_as(&enforcement, ENFORCEMENT_POLICY),
        Outcome::Failed
    );

    // The super admin count with the break-glass accounts unset and the range 2 to 8: one
    // super admin is below it whatever is left out; three or nine could change with them.
    for (admins, outcome) in [
        (1, Outcome::Failed),
        (3, Outcome::InsufficientEvidence),
        (9, Outcome::InsufficientEvidence),
    ] {
        let users = (0..admins)
            .map(|n| admin(&format!("{}", 1001 + n), "/", false, None))
            .collect();
        let [_, count, _] = unset(&Reading {
            users: Ok(users),
            policies: Ok(Vec::new()),
        });
        assert_eq!(count.outcome(), outcome, "{admins} super admins");
        if outcome == Outcome::InsufficientEvidence {
            assert_eq!(
                count.collection().coverage.reasons(),
                [CoverageReason::SettingNotSet]
            );
            assert_eq!(count.blocking_settings(), [BREAK_GLASS_ACCOUNTS.key]);
        } else {
            assert!(count.blocking_settings().is_empty());
        }
        assert_eq!(
            replayed_as(&count, SUPER_ADMIN_COUNT),
            outcome,
            "{admins} super admins"
        );
    }
}

#[test]
fn the_largest_lists_an_operator_can_save_keep_each_record_within_one_export() {
    // As many short user IDs as one change's body holds, none of them in the user list.
    let ids = largest_valid_excluded_ids();
    let most = ids.len();
    let list = Value::Names { names: ids };
    let settings = UserTestSettings {
        enrollment: Settings::defaults(PARAMETERS[0].parameters)
            .with(EXCLUDED_ACCOUNTS.key, list.clone()),
        super_admins: Settings::defaults(PARAMETERS[1].parameters)
            .with(BREAK_GLASS_ACCOUNTS.key, list.clone()),
        enforcement: Settings::defaults(PARAMETERS[2].parameters).with(EXCLUDED_ACCOUNTS.key, list),
    };
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![
            user("1", "/Sales", true, false, false),
            admin("1001", "/", false, None),
            admin("1002", "/", false, None),
        ]),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let results = user_list_results(&run(&granted), &reading, &settings);
    for result in &results {
        assert!(
            portable::fits("northwind", result),
            "{}",
            result.collection().rule.id
        );
        assert_eq!(result.settings().len(), settings_count(result));
        assert_eq!(
            replayed_as(result, result.collection().rule),
            result.outcome()
        );
    }
    let [enrollment, count, _] = results;
    // Every counted super admin stays in the record, ahead of the break-glass accounts.
    for id in ["1001", "1002"] {
        assert!(
            count
                .observations()
                .iter()
                .any(|fact| fact.key == format!("super-admin-{id}")),
            "super admin {id} left out"
        );
    }
    // None of the listed IDs is in the user list, so each is named once as excluded or as a
    // break-glass account; the ones left out are counted.
    for (result, prefix) in [(&enrollment, "excluded-"), (&count, "break-glass-")] {
        let listed = result
            .observations()
            .iter()
            .filter(|fact| fact.key.starts_with(prefix))
            .count();
        assert!(listed < most, "{prefix}");
        let note = result
            .observations()
            .iter()
            .find(|fact| fact.key == "accounts-not-listed")
            .unwrap_or_else(|| panic!("{} counts no account", result.collection().rule.id));
        assert!(
            note.detail.starts_with(&format!("{} ", most - listed)),
            "{}",
            note.detail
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

/// One enrolled, enforced account plus `count` active accounts that are neither enrolled nor
/// enforced, with `prefix`-prefixed Directory user IDs.
fn two_step_users_with_prefix(count: usize, prefix: &str) -> Vec<User> {
    let account = |id: String, enabled: bool| User {
        user_id: id.clone(),
        customer_id: "Cfixture".to_owned(),
        super_admin: false,
        suspended: false,
        archived: false,
        enrolled: enabled,
        enforced: enabled,
        primary_email: Some(format!("user-{id}@northwind.example")),
        aliases: Vec::new(),
        non_editable_aliases: Vec::new(),
        name: Some(open_compliance_google_workspace::AccountName {
            full_name: Some(format!("User {id}")),
        }),
        org_unit_path: Some("/Sales".to_owned()),
        last_login_time: None,
    };
    let mut users = Vec::with_capacity(count + 1);
    users.push(account(format!("{prefix}00000"), true));
    for n in 1..=count {
        users.push(account(format!("{prefix}{n:05}"), false));
    }
    users
}

/// One enrolled, enforced account plus `count` active accounts that are neither enrolled nor
/// enforced, with 21-digit Directory user IDs.
fn large_two_step_users(count: usize) -> Vec<User> {
    two_step_users_with_prefix(count, "1000000000000000")
}

/// 96-digit valid Directory user ID prefix (within the 128-byte limit) so ~800 accounts exceed the
/// 64 KiB export limit in both enrollment observations and judged enforcement lists.
const WIDE_USER_ID_PREFIX: &str =
    "1000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

#[test]
fn five_thousand_unenrolled_and_unenforced_accounts_fit_one_export_and_replay() {
    let granted = granted();
    let reading = Reading {
        users: Ok(large_two_step_users(5_000)),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [enrollment, _, enforcement] =
        user_list_results(&run(&granted), &reading, &settings_of(&excluding(&[])));

    for result in [&enrollment, &enforcement] {
        assert_eq!(result.outcome(), Outcome::Failed);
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
        let slice = bytes.as_slice();
        let verified = portable::verify_judged(slice, &digest, RULES, &JUDGES);
        assert_eq!(verified.unwrap().outcome, Outcome::Failed);

        let forged = edited(result, |document| {
            document["outcome"] = json!("passed");
        });
        assert!(forged.replay_judged(RULES, &JUDGES).is_err());
    }

    let listed_users = enrollment
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("user-"))
        .count();
    let enrollment_doc = enrollment.document().unwrap();
    let enrollment_judged = enrollment_doc["judged"]["notEnrolled"]
        .as_array()
        .unwrap()
        .len();
    let omitted = enrollment_doc["judged"]["notEnrolledOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(listed_users > 0 && listed_users < 5_000, "{listed_users}");
    assert_eq!(enrollment_judged, listed_users);
    assert_eq!(omitted, 5_000 - listed_users);
    let note = enrollment
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .expect("enrollment record names omitted count");
    assert!(
        note.detail.starts_with(&format!("{omitted} ")) && note.detail.contains("not listed here"),
        "{}",
        note.detail
    );

    // Excluding every listed account still fails because omitted failing accounts remain.
    let listed_ids = enrollment_doc["judged"]["notEnrolled"].clone();
    let masked = edited(&enrollment, |document| {
        set_recorded(
            document,
            EXCLUDED_ACCOUNTS.key,
            json!({"state": "operator", "value": {"kind": "names", "names": listed_ids}}),
        );
        document["outcome"] = json!("passed");
    });
    assert!(masked.replay_judged(RULES, &JUDGES).is_err());

    let enforcement_doc = enforcement.document().unwrap();
    let enforcement_judged = enforcement_doc["judged"]["accounts"]["notEnforced"]
        .as_array()
        .unwrap()
        .len();
    let omitted = enforcement_doc["judged"]["accounts"]["notEnforcedOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(
        enforcement_judged > 0 && enforcement_judged < 5_000,
        "{enforcement_judged}"
    );
    assert_eq!(omitted, 5_000 - enforcement_judged);
    let note = enforcement
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .expect("enforcement record names omitted count");
    assert!(
        note.detail.starts_with(&format!("{omitted} "))
            && note.detail.contains("judged account list")
            && !note.detail.contains("not listed here"),
        "{}",
        note.detail
    );
}

#[test]
fn trimmed_two_step_records_preserve_excluded_and_unset_outcomes_on_replay() {
    const UNENROLLED: usize = 800;
    let excluded_in_list = "100000000000000090001";
    let excluded_missing = "100000000000000090002";
    let base_users = two_step_users_with_prefix(UNENROLLED, WIDE_USER_ID_PREFIX);
    let mut users = base_users.clone();
    let excluded_user = user(excluded_in_list, "/Service", false, false, false);
    users.push(excluded_user);

    let granted = granted();
    let reading = Reading {
        users: Ok(users),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [enrollment, _, enforcement] = user_list_results(
        &run(&granted),
        &reading,
        &settings_of(&excluding(&[excluded_in_list, excluded_missing])),
    );

    for result in [&enrollment, &enforcement] {
        assert_eq!(result.outcome(), Outcome::Failed);
        assert!(portable::fits("northwind", result));
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::Failed
        );
    }

    let listed_users = enrollment
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("user-"))
        .count();
    let enrollment_doc = enrollment.document().unwrap();
    let not_enrolled: Vec<&str> = enrollment_doc["judged"]["notEnrolled"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    let omitted = enrollment_doc["judged"]["notEnrolledOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(omitted > 0, "expected enrollment trimming");
    assert!(not_enrolled.contains(&excluded_in_list));
    assert_eq!(not_enrolled.len(), listed_users + 1);
    assert_eq!(listed_users + omitted, UNENROLLED);
    let note = enrollment
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .unwrap();
    assert!(
        note.detail.starts_with(&format!("{omitted} "))
            && note.detail.contains("2 excluded accounts"),
        "{}",
        note.detail
    );

    let enforcement_doc = enforcement.document().unwrap();
    let not_enforced: Vec<&str> = enforcement_doc["judged"]["accounts"]["notEnforced"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id.as_str().unwrap())
        .collect();
    let omitted = enforcement_doc["judged"]["accounts"]["notEnforcedOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert!(omitted > 0, "expected enforcement trimming");
    assert!(not_enforced.contains(&excluded_in_list));
    assert_eq!((not_enforced.len() - 1) + omitted, UNENROLLED);
    let note = enforcement
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .unwrap();
    assert!(
        note.detail.starts_with(&format!("{omitted} ")),
        "{}",
        note.detail
    );

    // With excluded accounts unset and policy in force, both wait for the setting and replay.
    let [enrollment_unset, _, enforcement_unset] = unset(&Reading {
        users: Ok(base_users.clone()),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    });
    for result in [&enrollment_unset, &enforcement_unset] {
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert!(portable::fits("northwind", result));
        assert!(
            result
                .observations()
                .iter()
                .any(|fact| fact.key == "setting-missing")
        );
        assert_eq!(
            replayed_as(result, result.collection().rule),
            Outcome::InsufficientEvidence
        );
    }
    let doc = enrollment_unset.document().unwrap();
    assert!(doc["judged"]["notEnrolledOmitted"].as_u64().unwrap() > 0);
    let doc = enforcement_unset.document().unwrap();
    let accounts = &doc["judged"]["accounts"];
    assert!(accounts["notEnforcedOmitted"].as_u64().unwrap() > 0);

    // With a policy off, enforcement fails regardless of excluded accounts and still replays.
    let [_, _, policy_off] = unset(&Reading {
        users: Ok(base_users),
        policies: Ok(vec![policy("root", None)]),
    });
    assert_eq!(policy_off.outcome(), Outcome::Failed);
    assert!(portable::fits("northwind", &policy_off));
    assert_eq!(
        replayed_as(&policy_off, ENFORCEMENT_POLICY),
        Outcome::Failed
    );
    let doc = policy_off.document().unwrap();
    let accounts = &doc["judged"]["accounts"];
    assert!(accounts["notEnforcedOmitted"].as_u64().unwrap() > 0);
}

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

/// Active users distributed across `units` organizational units, with `per_unit` users in each.
fn multi_unit_users(units: usize, per_unit: usize, enabled: bool) -> Vec<User> {
    let mut users = Vec::with_capacity(units * per_unit);
    let mut next_id = 1usize;
    for unit_index in 1..=units {
        let org_unit = format!("/Org/Division-{unit_index:03}/Team-{unit_index:03}");
        for _ in 0..per_unit {
            let id = format!("1000000000000000{next_id:05}");
            next_id += 1;
            users.push(User {
                user_id: id.clone(),
                customer_id: "Cfixture".to_owned(),
                super_admin: false,
                suspended: false,
                archived: false,
                enrolled: enabled,
                enforced: enabled,
                primary_email: Some(format!("user-{id}@northwind.example")),
                aliases: Vec::new(),
                non_editable_aliases: Vec::new(),
                name: Some(open_compliance_google_workspace::AccountName {
                    full_name: Some(format!("User {id}")),
                }),
                org_unit_path: Some(org_unit.clone()),
                last_login_time: None,
            });
        }
    }
    users
}

fn multi_unit_policies(units: usize, from: Option<&str>) -> Vec<Policy> {
    (1..=units)
        .map(|unit_index| {
            policy(
                &format!("division-{unit_index:03}-team-{unit_index:03}"),
                from,
            )
        })
        .collect()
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
fn multi_unit_enrollment_records_fit_one_export_and_replay_whether_passing_or_failing() {
    let granted = granted();
    let settings = settings_of(&excluding(&[]));

    // Passing 210-OU tenant: zero trimmable accounts, yet unit-* observations exceed MAX_BYTES.
    let passing_reading = Reading {
        users: Ok(multi_unit_users(210, 1, true)),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let untrimmed_passing =
        super::all_users_result(&run(&granted), &passing_reading, &excluding(&[]))
            .with_settings(settings.enrollment.clone());
    assert!(
        !portable::fits("northwind", &untrimmed_passing),
        "fixture must exceed MAX_BYTES before trimming"
    );
    let [passing, _, _] = user_list_results(&run(&granted), &passing_reading, &settings);
    assert_exports_and_replays(&passing, Outcome::Passed);
    let listed_units = passing
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("unit-"))
        .count();
    assert!(listed_units > 0 && listed_units < 210, "{listed_units}");
    let units_note = passing
        .observations()
        .iter()
        .find(|fact| fact.key == "units-not-listed")
        .expect("passing multi-OU record counts omitted units");
    assert!(
        units_note
            .detail
            .starts_with(&format!("{} ", 210 - listed_units)),
        "{}",
        units_note.detail
    );
    assert!(
        passing
            .observations()
            .iter()
            .all(|fact| fact.key != "accounts-not-listed"),
        "passing record omits no accounts"
    );
    assert!(
        passing
            .observations()
            .iter()
            .any(|fact| fact.key == "summary" && fact.detail.starts_with("210 of 210 active users"))
    );
    assert!(
        passing.document().unwrap()["judged"]
            .get("notEnrolledOmitted")
            .is_none()
    );

    // Failing 210-OU tenant with 420 unenrolled users: trims all failing accounts and excess
    // units.
    let failing_reading = Reading {
        users: Ok(multi_unit_users(210, 2, false)),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [failing, _, _] = user_list_results(&run(&granted), &failing_reading, &settings);
    assert_exports_and_replays(&failing, Outcome::Failed);
    let listed_units = failing
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("unit-"))
        .count();
    let listed_users = failing
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("user-"))
        .count();
    assert!(listed_units > 0 && listed_units < 210, "{listed_units}");
    assert_eq!(listed_users, 0);
    assert_eq!(
        failing.document().unwrap()["judged"]["notEnrolledOmitted"]
            .as_u64()
            .unwrap(),
        420
    );
    let accounts_note = failing
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .unwrap();
    assert!(
        accounts_note.detail.starts_with("420 "),
        "{}",
        accounts_note.detail
    );
    let units_note = failing
        .observations()
        .iter()
        .find(|fact| fact.key == "units-not-listed")
        .unwrap();
    assert!(
        units_note
            .detail
            .starts_with(&format!("{} ", 210 - listed_units)),
        "{}",
        units_note.detail
    );

    // Failing unit sorted last stays ahead of passing units when trimming.
    let mut mixed_users = multi_unit_users(210, 1, true);
    mixed_users.last_mut().unwrap().enrolled = false;
    let mixed_reading = Reading {
        users: Ok(mixed_users),
        policies: Ok(vec![policy("root", Some("2026-01-15T00:00:00Z"))]),
    };
    let [mixed, _, _] = user_list_results(&run(&granted), &mixed_reading, &settings);
    assert_exports_and_replays(&mixed, Outcome::Failed);
    assert!(
        mixed
            .observations()
            .iter()
            .any(|fact| fact.key == "unit-/Org/Division-210/Team-210"),
        "failing unit must stay ahead of passing units"
    );
}

#[test]
fn multi_unit_and_policy_enforcement_records_fit_one_export_and_replay() {
    let granted = granted();
    let settings = settings_of(&excluding(&[]));

    // Passing 250-policy tenant: zero trimmable accounts, yet policy-* observations exceed
    // MAX_BYTES.
    let passing_reading = Reading {
        users: Ok(vec![user("1", "/Sales", true, false, false)]),
        policies: Ok(multi_unit_policies(250, Some("2026-01-15T00:00:00Z"))),
    };
    let untrimmed_passing =
        super::enforcement_result(&run(&granted), &passing_reading, &excluding(&[]))
            .with_settings(settings.enforcement.clone());
    assert!(
        !portable::fits("northwind", &untrimmed_passing),
        "fixture must exceed MAX_BYTES before trimming"
    );
    let [_, _, passing] = user_list_results(&run(&granted), &passing_reading, &settings);
    assert_exports_and_replays(&passing, Outcome::Passed);
    let listed_policies = passing
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("policy-"))
        .count();
    assert!(
        listed_policies > 0 && listed_policies < 250,
        "{listed_policies}"
    );
    let policies_note = passing
        .observations()
        .iter()
        .find(|fact| fact.key == "policies-not-listed")
        .expect("passing multi-policy record counts omitted policies");
    assert!(
        policies_note
            .detail
            .starts_with(&format!("{} ", 250 - listed_policies)),
        "{}",
        policies_note.detail
    );
    assert!(
        passing
            .observations()
            .iter()
            .all(|fact| fact.key != "accounts-not-listed" && fact.key != "units-not-listed")
    );

    // Failing 110-OU + 110-policy tenant with 440 unenforced accounts and a failing policy
    // sorted last.
    let mut mixed_policies = multi_unit_policies(109, Some("2026-01-15T00:00:00Z"));
    mixed_policies.push(policy("division-110-team-110", None));
    let failing_110_reading = Reading {
        users: Ok(multi_unit_users(110, 4, false)),
        policies: Ok(mixed_policies),
    };
    let [_, _, failing_110] = user_list_results(&run(&granted), &failing_110_reading, &settings);
    assert_exports_and_replays(&failing_110, Outcome::Failed);
    assert!(
        failing_110
            .observations()
            .iter()
            .any(|fact| fact.key == "policy-unit-orgUnits/division-110-team-110"),
        "failing policy must stay ahead of passing policies"
    );
    let listed_policies = failing_110
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("policy-"))
        .count();
    assert!(
        listed_policies > 0 && listed_policies < 110,
        "{listed_policies}"
    );
    let policies_note = failing_110
        .observations()
        .iter()
        .find(|fact| fact.key == "policies-not-listed")
        .unwrap();
    assert!(
        policies_note
            .detail
            .starts_with(&format!("{} ", 110 - listed_policies)),
        "{}",
        policies_note.detail
    );
    let doc = failing_110.document().unwrap();
    let omitted_accounts = doc["judged"]["accounts"]["notEnforcedOmitted"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(omitted_accounts, 440);
    let accounts_note = failing_110
        .observations()
        .iter()
        .find(|fact| fact.key == "accounts-not-listed")
        .unwrap();
    assert!(
        accounts_note
            .detail
            .starts_with(&format!("{omitted_accounts} "))
            && accounts_note.detail.contains("judged account list")
            && !accounts_note.detail.contains("not listed here"),
        "{}",
        accounts_note.detail
    );

    // Failing 250-OU + 250-policy tenant: trims accounts, all passing policies, and excess units.
    let failing_250_reading = Reading {
        users: Ok(multi_unit_users(250, 1, false)),
        policies: Ok(multi_unit_policies(250, Some("2026-01-15T00:00:00Z"))),
    };
    let [_, _, failing_250] = user_list_results(&run(&granted), &failing_250_reading, &settings);
    assert_exports_and_replays(&failing_250, Outcome::Failed);
    let listed_units = failing_250
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("unit-"))
        .count();
    let listed_policies = failing_250
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("policy-"))
        .count();
    assert_eq!(listed_policies, 0);
    assert!(listed_units > 0 && listed_units < 250, "{listed_units}");
    assert!(
        failing_250
            .observations()
            .iter()
            .any(|fact| fact.key == "policies-not-listed" && fact.detail.starts_with("250 "))
    );
    assert!(failing_250.observations().iter().any(|fact| {
        fact.key == "units-not-listed"
            && fact.detail.starts_with(&format!("{} ", 250 - listed_units))
    }));
    assert!(failing_250.observations().iter().any(|fact| {
        fact.key == "accounts-not-listed"
            && fact.detail.starts_with("250 ")
            && fact.detail.contains("judged account list")
    }));

    // Failing 250 failing policies with zero failing accounts: trims policy-* and replays Failed.
    let failing_policies_reading = Reading {
        users: Ok(vec![user("1", "/Sales", true, false, false)]),
        policies: Ok(multi_unit_policies(250, None)),
    };
    let [_, _, failing_policies] =
        user_list_results(&run(&granted), &failing_policies_reading, &settings);
    assert_exports_and_replays(&failing_policies, Outcome::Failed);
    let listed_policies = failing_policies
        .observations()
        .iter()
        .filter(|fact| fact.key.starts_with("policy-"))
        .count();
    assert!(
        listed_policies > 0 && listed_policies < 250,
        "{listed_policies}"
    );
    assert!(failing_policies.observations().iter().any(|fact| {
        fact.key == "policies-not-listed"
            && fact
                .detail
                .starts_with(&format!("{} ", 250 - listed_policies))
    }));
}

#[test]
fn large_excluded_accounts_with_many_units_and_policies_trims_to_fit_and_replays() {
    let granted = granted();
    let excluded_ids = largest_valid_excluded_ids();
    let excluded_value = Value::Names {
        names: excluded_ids.clone(),
    };
    assert!(EXCLUDED_ACCOUNTS.accepts(&excluded_value));
    let settings = UserTestSettings {
        enrollment: Settings::defaults(PARAMETERS[0].parameters)
            .with(EXCLUDED_ACCOUNTS.key, excluded_value.clone()),
        super_admins: Settings::defaults(PARAMETERS[1].parameters),
        enforcement: Settings::defaults(PARAMETERS[2].parameters)
            .with(EXCLUDED_ACCOUNTS.key, excluded_value),
    };
    let base_excluded_users: Vec<User> = excluded_ids
        .iter()
        .map(|id| user(id, "/Service", false, false, false))
        .collect();

    // Passing run: every excluded account is active and unenrolled/unenforced (so it stays in
    // settings, setting-excluded_accounts, and judged for ~49 KiB base), paired with 70 OUs and
    // 70 policies that push untrimmed records over 64 KiB.
    let mut passing_users = base_excluded_users.clone();
    passing_users.extend(multi_unit_users(70, 1, true));
    let passing_reading = Reading {
        users: Ok(passing_users),
        policies: Ok(multi_unit_policies(70, Some("2026-01-15T00:00:00Z"))),
    };
    let [passing_enrollment, _, passing_enforcement] =
        user_list_results(&run(&granted), &passing_reading, &settings);
    for result in [&passing_enrollment, &passing_enforcement] {
        assert_exports_and_replays(result, Outcome::Passed);
        // Removing excluded_accounts on replay must fail because all excluded IDs stayed in judged.
        let unexcluded = edited(result, |document| {
            set_recorded(document, EXCLUDED_ACCOUNTS.key, json!({"state": "none"}));
        });
        assert!(unexcluded.replay_judged(RULES, &JUDGES).is_err());
    }
    let enrollment_doc = passing_enrollment.document().unwrap();
    assert_eq!(
        enrollment_doc["judged"]["notEnrolled"]
            .as_array()
            .unwrap()
            .len(),
        excluded_ids.len()
    );
    let enforcement_doc = passing_enforcement.document().unwrap();
    assert_eq!(
        enforcement_doc["judged"]["accounts"]["notEnforced"]
            .as_array()
            .unwrap()
            .len(),
        excluded_ids.len()
    );
    assert!(
        passing_enrollment
            .observations()
            .iter()
            .any(|fact| fact.key == "units-not-listed")
    );
    assert!(
        passing_enforcement
            .observations()
            .iter()
            .any(|fact| fact.key == "policies-not-listed")
    );

    // Failing run: same ~49 KiB base plus 70 failing OUs and 70 policies.
    let mut failing_users = base_excluded_users;
    failing_users.extend(multi_unit_users(70, 2, false));
    let failing_reading = Reading {
        users: Ok(failing_users),
        policies: Ok(multi_unit_policies(70, Some("2026-01-15T00:00:00Z"))),
    };
    let [failing_enrollment, _, failing_enforcement] =
        user_list_results(&run(&granted), &failing_reading, &settings);
    for result in [&failing_enrollment, &failing_enforcement] {
        assert_exports_and_replays(result, Outcome::Failed);
    }
    assert!(
        failing_enrollment
            .observations()
            .iter()
            .any(|fact| fact.key == "units-not-listed")
    );
    assert!(
        failing_enforcement
            .observations()
            .iter()
            .any(|fact| fact.key == "policies-not-listed")
    );
    assert!(
        failing_enforcement
            .observations()
            .iter()
            .any(|fact| fact.key == "units-not-listed")
    );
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
