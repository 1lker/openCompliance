use chrono::{DateTime, Duration, NaiveDate, Utc};
use open_compliance_google_workspace::{
    Reading, SCOPES, SourceError,
    users::{Parameters, User},
};
use serde_json::json;

use super::{GRACE_DAYS_PARAMETER, LEAVERS_SUSPENDED, leavers_result};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        google_directory::Run,
        portable::{self, Bundle, FORMAT},
    },
    hr_roster::{Person, Recorded, Roster, Status},
};

const WORKSPACE: &str = "northwind";

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&Utc)
}

/// When the run finished; every date below is counted from it.
fn finished() -> DateTime<Utc> {
    at("2026-12-06T10:00:05Z")
}

/// The day `days` before the run finished.
fn ago(days: i64) -> NaiveDate {
    (finished() - Duration::days(days)).date_naive()
}

fn granted() -> Vec<String> {
    SCOPES.iter().map(ToString::to_string).collect()
}

fn run(granted: &[String]) -> Run<'_> {
    Run {
        customer: "Cfixture",
        granted,
        started_at: at("2026-12-06T10:00:00Z"),
        finished_at: finished(),
    }
}

fn account(id: &str, email: &str, suspended: bool, archived: bool) -> User {
    serde_json::from_value(json!({
        "id": id,
        "customerId": "Cfixture",
        "primaryEmail": email,
        "name": {"fullName": format!("User {id}")},
        "isAdmin": false,
        "suspended": suspended,
        "archived": archived,
        "isEnrolledIn2Sv": true,
        "isEnforcedIn2Sv": true,
        "orgUnitPath": "/Sales"
    }))
    .unwrap()
}

fn leaver(id: &str, email: Option<&str>, end: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status: Status::Leaver,
        source_status: "TERMINATED".to_owned(),
        start_date: Some(ago(900)),
        end_date: end,
        work_email: email.map(str::to_owned),
        manager_id: None,
        department: None,
        title: None,
    }
}

fn employee(id: &str, email: &str) -> Person {
    Person {
        status: Status::Active,
        source_status: "ACTIVE".to_owned(),
        end_date: None,
        ..leaver(id, Some(email), None)
    }
}

fn roster(people: Vec<Person>) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of: finished() - Duration::hours(2),
            complete: true,
            people,
        },
    }
}

fn grace(days: Option<u32>) -> Parameters {
    Parameters::default().with_leaver_grace_days(days)
}

fn check(users: Vec<User>, people: Vec<Person>, days: Option<u32>) -> CheckResult {
    let granted = granted();
    let reading = Reading {
        users: Ok(users),
        policies: Ok(Vec::new()),
    };
    leavers_result(
        WORKSPACE,
        &run(&granted),
        &reading,
        Some(&roster(people)),
        &grace(days),
    )
}

fn fact<'a>(result: &'a CheckResult, key: &str) -> Option<(&'a str, &'a str)> {
    result
        .observations()
        .iter()
        .find(|fact| fact.key == key)
        .map(|fact| (fact.label.as_str(), fact.detail.as_str()))
}

/// The exported record of `result`, replayed offline as a reader of the file would.
fn replayed(result: &CheckResult) -> Outcome {
    let bundle = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    };
    bundle.replay([LEAVERS_SUSPENDED]).unwrap().outcome
}

#[test]
fn a_leaver_with_no_account_or_one_that_cannot_sign_in_passes_and_one_still_active_fails() {
    let users = vec![
        account("1", "cleo@northwind.example", true, false),
        account("2", "dev@northwind.example", false, true),
        account("3", "ana@northwind.example", false, false),
    ];
    let people = vec![
        leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
        leaver("w-dev", Some("dev@northwind.example"), Some(ago(30))),
        leaver("w-gone", Some("gone@northwind.example"), Some(ago(30))),
        employee("w-ana", "ana@northwind.example"),
    ];
    let passed = check(users.clone(), people.clone(), Some(14));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert_eq!(
        fact(&passed, "leaver-w-cleo").unwrap().0,
        "Account suspended"
    );
    assert_eq!(fact(&passed, "leaver-w-dev").unwrap().0, "Account archived");
    assert_eq!(fact(&passed, "leaver-w-gone").unwrap().0, "No account");
    assert!(
        fact(&passed, "leaver-w-ana").is_none(),
        "a person still employed is not judged"
    );
    assert_eq!(replayed(&passed), Outcome::Passed);

    // Ana leaves and her account can still sign in 30 days later, past the 14 grace days.
    let mut people = people;
    people[3] = leaver("w-ana", Some("ana@northwind.example"), Some(ago(30)));
    let failed = check(users, people, Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    let (label, detail) = fact(&failed, "leaver-w-ana").unwrap();
    assert_eq!(label, "Account still active");
    assert!(
        detail.contains("ana@northwind.example") && detail.contains("User 3"),
        "{detail}"
    );
    let summary = fact(&failed, "summary").unwrap().1;
    assert!(summary.starts_with("4 of 4 people who left"), "{summary}");
    assert_eq!(replayed(&failed), Outcome::Failed);
}

#[test]
fn unset_grace_days_leave_only_an_account_still_active_after_the_end_date_undecided() {
    let users = vec![
        account("1", "cleo@northwind.example", true, false),
        account("3", "ana@northwind.example", false, false),
    ];
    // Ana's account can still sign in after her end date: with no grace days that decides
    // nothing, and the record names the parameter and how many people wait on it.
    let undecided = check(
        users.clone(),
        vec![
            leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
            leaver("w-ana", Some("ana@northwind.example"), Some(ago(30))),
        ],
        None,
    );
    assert_eq!(undecided.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        undecided.collection().coverage.state(),
        CoverageState::Complete
    );
    let (label, detail) = fact(&undecided, &format!("parameter-{GRACE_DAYS_PARAMETER}")).unwrap();
    assert_eq!(label, "Parameter not set");
    assert!(detail.contains(GRACE_DAYS_PARAMETER), "{detail}");
    assert_eq!(fact(&undecided, "leaver-w-ana").unwrap().0, "Undecided");
    assert_eq!(replayed(&undecided), Outcome::InsufficientEvidence);

    // Every account that matters is suspended: no grace days would change that.
    let passed = check(
        users.clone(),
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        None,
    );
    assert_eq!(passed.outcome(), Outcome::Passed);

    // Ana's last day is today: she is not due whatever the grace days.
    let not_due = check(
        users,
        vec![leaver("w-ana", Some("ana@northwind.example"), Some(ago(0)))],
        None,
    );
    assert_eq!(not_due.outcome(), Outcome::NotApplicable);
    assert_eq!(fact(&not_due, "leaver-w-ana").unwrap().0, "Not due yet");
    assert_eq!(replayed(&not_due), Outcome::NotApplicable);
}

#[test]
fn an_account_is_due_the_day_after_the_end_date_plus_the_grace_days() {
    let users = vec![account("3", "ana@northwind.example", false, false)];
    let ana = |end| vec![leaver("w-ana", Some("ana@northwind.example"), Some(end))];
    for (end, days, outcome) in [
        // The end date plus 14 days is today: not due yet.
        (ago(14), 14, Outcome::NotApplicable),
        (ago(15), 14, Outcome::Failed),
        // With no grace days, the end date itself is not due, the day after it is.
        (ago(0), 0, Outcome::NotApplicable),
        (ago(1), 0, Outcome::Failed),
        // A sum past the last date the calendar holds is never due, and does not overflow.
        (ago(1), u32::MAX, Outcome::NotApplicable),
    ] {
        assert_eq!(
            check(users.clone(), ana(end), Some(days)).outcome(),
            outcome,
            "ended {end}, {days} grace days"
        );
    }
}

#[test]
fn a_work_email_matches_the_primary_email_whatever_its_case() {
    let result = check(
        vec![account("3", "Ana@Northwind.example", false, false)],
        vec![leaver(
            "w-ana",
            Some(" ANA@northwind.EXAMPLE "),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
}

/// A work email that is an alias of an account, its own or one from a domain alias, reaches that
/// account: the person is judged by it and never passes as having no account.
#[test]
fn a_work_email_that_is_an_alias_of_an_account_is_matched_to_that_account() {
    for (aliases, derived) in [
        (vec!["Dana@Northwind.example".to_owned()], Vec::new()),
        (Vec::new(), vec!["dana@northwind.example".to_owned()]),
    ] {
        let mut active = account("7", "dana.ross@northwind.example", false, false);
        active.aliases = aliases;
        active.non_editable_aliases = derived;
        let people = vec![leaver(
            "w-dana",
            Some("dana@northwind.example"),
            Some(ago(30)),
        )];
        let failed = check(vec![active.clone()], people.clone(), Some(14));
        assert_eq!(failed.outcome(), Outcome::Failed);
        assert_eq!(
            fact(&failed, "leaver-w-dana").unwrap().0,
            "Account still active"
        );

        let mut suspended = active;
        suspended.suspended = true;
        let passed = check(vec![suspended], people, Some(14));
        assert_eq!(passed.outcome(), Outcome::Passed);
        assert_eq!(
            fact(&passed, "leaver-w-dana").unwrap().0,
            "Account suspended"
        );
    }
}

/// Dana left and was hired again under a new email, and her old email stayed on her new account
/// as an alias: the account is not the leaver's alone, so it decides nothing for her.
#[test]
fn an_account_another_person_on_the_roster_reaches_is_not_the_leavers_alone() {
    let mut rehired = account("7", "dana.ross@northwind.example", false, false);
    rehired.aliases = vec!["dana@northwind.example".to_owned()];
    let people = vec![
        leaver("w-dana-old", Some("dana@northwind.example"), Some(ago(400))),
        employee("w-dana", "dana.ross@northwind.example"),
    ];
    let result = check(vec![rehired], people, Some(14));
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(fact(&result, "leaver-w-dana-old").unwrap().0, "Undecided");
}

#[test]
fn a_person_who_cannot_be_matched_to_one_account_is_undecided_and_a_failure_still_stands() {
    let users = vec![
        account("3", "ana@northwind.example", false, false),
        account("4", "ben@northwind.example", false, false),
        account("5", "fen@northwind.example", false, false),
    ];
    let people = vec![
        // No work email: no account can be matched.
        leaver("w-nomail", None, Some(ago(30))),
        // No end date while the account can still sign in.
        leaver("w-ben", Some("ben@northwind.example"), None),
        // Fen left and was hired again under the same email: the account is not hers alone.
        leaver("w-fen-old", Some("fen@northwind.example"), Some(ago(400))),
        employee("w-fen", "fen@northwind.example"),
    ];
    let undecided = check(users.clone(), people.clone(), Some(14));
    assert_eq!(undecided.outcome(), Outcome::InsufficientEvidence);
    for key in ["leaver-w-nomail", "leaver-w-ben", "leaver-w-fen-old"] {
        assert_eq!(fact(&undecided, key).unwrap().0, "Undecided", "{key}");
    }

    // One person still active after the grace days fails the test whatever else is undecided.
    let mut people = people;
    people.push(leaver(
        "w-ana",
        Some("ana@northwind.example"),
        Some(ago(30)),
    ));
    let failed = check(users, people, Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(
        fact(&failed, "leaver-w-ana").unwrap().0,
        "Account still active"
    );
}

#[test]
fn no_roster_or_one_not_read_in_full_is_insufficient_evidence_never_a_pass() {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![account("1", "cleo@northwind.example", true, false)]),
        policies: Ok(Vec::new()),
    };
    let mut partial = roster(vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )]);
    partial.roster.complete = false;
    for (recorded, said) in [
        (None, "No HR connector"),
        (Some(&partial), "not read in full"),
    ] {
        let result = leavers_result(
            WORKSPACE,
            &run(&granted),
            &reading,
            recorded,
            &grace(Some(14)),
        );
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SourceUnavailable]
        );
        let (_, detail) = fact(&result, "evidence-gap-roster").unwrap();
        assert!(detail.contains(said), "{detail}");
        assert!(fact(&result, "leaver-w-cleo").is_none());
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

#[test]
fn a_user_list_not_read_in_full_or_empty_is_insufficient_evidence() {
    let granted = granted();
    let unread = Reading {
        users: Err(SourceError::ScopeDenied),
        policies: Ok(Vec::new()),
    };
    let people = vec![leaver(
        "w-gone",
        Some("gone@northwind.example"),
        Some(ago(30)),
    )];
    let result = leavers_result(
        WORKSPACE,
        &run(&granted[1..]),
        &unread,
        Some(&roster(people.clone())),
        &grace(Some(14)),
    );
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        result.collection().coverage.reasons(),
        [CoverageReason::MissingPermission]
    );
    let (_, detail) = fact(&result, "evidence-gap").unwrap();
    assert!(
        detail.contains(LEAVERS_SUSPENDED.permissions[0]),
        "{detail}"
    );

    // An empty directory is no evidence that the person has no account.
    assert_eq!(
        check(Vec::new(), people, Some(14)).outcome(),
        Outcome::InsufficientEvidence
    );
}

#[test]
fn a_roster_with_nobody_who_left_is_not_applicable() {
    let result = check(
        vec![account("3", "ana@northwind.example", false, false)],
        vec![employee("w-ana", "ana@northwind.example")],
        Some(14),
    );
    assert_eq!(result.outcome(), Outcome::NotApplicable);
    assert!(fact(&result, "none-leavers").is_some());
}

#[test]
fn a_roster_with_many_leavers_records_a_result_that_still_exports() {
    let users: Vec<User> = (0..1500)
        .map(|n| {
            account(
                &format!("{n}"),
                &format!("person-{n}@northwind.example"),
                true,
                false,
            )
        })
        .chain([account("active", "ana@northwind.example", false, false)])
        .collect();
    let people: Vec<Person> = (0..1500)
        .map(|n| {
            leaver(
                &format!("w-{n}"),
                Some(&format!("person-{n}@northwind.example")),
                Some(ago(30)),
            )
        })
        .chain([leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )])
        .collect();
    let result = check(users, people, Some(14));
    assert_eq!(result.outcome(), Outcome::Failed);
    assert!(portable::fits(WORKSPACE, &result));
    assert!(
        fact(&result, "leaver-w-ana").is_some(),
        "the failure is listed"
    );
    let (_, rest) = fact(&result, "leavers-not-listed").unwrap();
    assert!(rest.contains("more people who left"), "{rest}");
    assert!(
        fact(&result, "summary")
            .unwrap()
            .1
            .starts_with("1501 of 1501")
    );
}
