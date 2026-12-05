use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{
    READ_SCOPE, ROLE_SCOPE, Reading, SCOPES, SourceError,
    users::{Parameters, User},
};
use serde_json::json;

use super::{ALL_USERS_2SV, Run, all_users_result};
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
    Reading { users: Ok(users) }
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
