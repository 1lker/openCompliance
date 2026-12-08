use chrono::{DateTime, Duration, NaiveDate, Utc};
use open_compliance_google_workspace::{Reading, SCOPES, SourceError, users::User};
use serde_json::json;

use super::{
    LEAVER_GRACE_DAYS, LEAVERS_JUDGE, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED, leavers_result,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        google_directory::Run,
        portable::{self, Bundle, FORMAT},
    },
    hr_roster::{Person, Recorded, Roster, Status},
    test_settings::{Settings, State, Value},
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
        workspace: WORKSPACE,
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

/// The test's settings with the grace days set to `days`, or unset.
fn grace(days: Option<u16>) -> Settings {
    let settings = Settings::defaults(LEAVERS_PARAMETERS.parameters);
    match days {
        Some(days) => settings.with(LEAVER_GRACE_DAYS.key, Value::Days { days }),
        None => settings,
    }
}

fn check(users: Vec<User>, people: Vec<Person>, days: Option<u16>) -> CheckResult {
    let granted = granted();
    let reading = Reading {
        users: Ok(users),
        policies: Ok(Vec::new()),
    };
    leavers_result(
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

/// The observation of the person `id` who left.
fn person<'a>(result: &'a CheckResult, id: &str) -> Option<(&'a str, &'a str)> {
    (0..4).find_map(|rank| fact(result, &format!("who-left-{rank}-{id}")))
}

/// The exported record of `result`, replayed offline as a reader of the file would, judged again
/// with the grace days it recorded.
fn replayed(result: &CheckResult) -> Outcome {
    let bundle = Bundle {
        format: FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    };
    bundle
        .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
        .unwrap()
        .outcome
}

/// The export of a leaver record `document`, addressed by the document's digest.
fn exported(mut document: serde_json::Value) -> Bundle {
    use sha2::{Digest, Sha256};
    document.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&document).unwrap());
    Bundle {
        format: FORMAT.to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        check_id: format!("{}-{digest:x}", LEAVERS_SUSPENDED.check_prefix),
        record: document,
    }
}

/// The record of `result` with `edit` applied, addressed again so only the edit is judged.
fn edited(result: &CheckResult, edit: impl FnOnce(&mut serde_json::Value)) -> Bundle {
    let mut document = result.document().unwrap();
    edit(&mut document);
    exported(document)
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
    assert_eq!(person(&passed, "w-cleo").unwrap().0, "Account suspended");
    assert_eq!(person(&passed, "w-dev").unwrap().0, "Account archived");
    assert_eq!(person(&passed, "w-gone").unwrap().0, "No account");
    assert!(
        person(&passed, "w-ana").is_none(),
        "a person still employed is not judged"
    );
    assert_eq!(replayed(&passed), Outcome::Passed);

    // Ana leaves and her account can still sign in 30 days later, past the 14 grace days.
    let mut people = people;
    people[3] = leaver("w-ana", Some("ana@northwind.example"), Some(ago(30)));
    let failed = check(users, people, Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    let (label, detail) = person(&failed, "w-ana").unwrap();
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
    // Ana was not judged: coverage is not complete, and an evidence gap says why.
    assert_eq!(
        undecided.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        undecided.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        fact(&undecided, "evidence-gap-grace-days").unwrap().0,
        "Evidence gap"
    );
    assert_eq!(undecided.settings()[0].state, State::Unset);
    assert_eq!(person(&undecided, "w-ana").unwrap().0, "Undecided");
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
    assert_eq!(
        passed.collection().coverage.state(),
        CoverageState::Complete
    );
    assert!(fact(&passed, "evidence-gap-grace-days").is_none());
    assert_eq!(replayed(&passed), Outcome::Passed);

    // Ana's last day is today: she is not due whatever the grace days.
    let not_due = check(
        users,
        vec![leaver("w-ana", Some("ana@northwind.example"), Some(ago(0)))],
        None,
    );
    assert_eq!(not_due.outcome(), Outcome::NotApplicable);
    assert_eq!(person(&not_due, "w-ana").unwrap().0, "Not due yet");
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
        // The longest grace days a setting holds.
        (ago(1), u16::MAX, Outcome::NotApplicable),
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
        assert_eq!(person(&failed, "w-dana").unwrap().0, "Account still active");

        let mut suspended = active;
        suspended.suspended = true;
        let passed = check(vec![suspended], people, Some(14));
        assert_eq!(passed.outcome(), Outcome::Passed);
        assert_eq!(person(&passed, "w-dana").unwrap().0, "Account suspended");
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
    assert_eq!(person(&result, "w-dana-old").unwrap().0, "Undecided");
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
    for id in ["w-nomail", "w-ben", "w-fen-old"] {
        assert_eq!(person(&undecided, id).unwrap().0, "Undecided", "{id}");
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
    assert_eq!(person(&failed, "w-ana").unwrap().0, "Account still active");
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
        let result = leavers_result(&run(&granted), &reading, recorded, &grace(Some(14)));
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(result.collection().coverage.state(), CoverageState::Unknown);
        assert_eq!(
            result.collection().coverage.reasons(),
            [CoverageReason::SourceUnavailable]
        );
        let (_, detail) = fact(&result, "evidence-gap-roster").unwrap();
        assert!(detail.contains(said), "{detail}");
        assert!(person(&result, "w-cleo").is_none());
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

    assert_eq!(replayed(&result), Outcome::InsufficientEvidence);

    // An empty directory is no evidence that the person has no account: nobody is judged, the
    // coverage is not complete and an evidence gap says why.
    let empty = check(Vec::new(), people, Some(14));
    assert_eq!(empty.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(empty.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        empty.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        fact(&empty, "evidence-gap-directory").unwrap().0,
        "Evidence gap"
    );
    assert!(person(&empty, "w-gone").is_none(), "nobody is judged");
    assert!(fact(&empty, "summary").is_none());
    assert!(
        fact(&empty, "roster").is_some(),
        "the result names the roster"
    );
    assert_eq!(replayed(&empty), Outcome::InsufficientEvidence);
}

#[test]
fn a_roster_with_nobody_who_left_is_not_applicable() {
    let result = check(
        vec![account("3", "ana@northwind.example", false, false)],
        vec![employee("w-ana", "ana@northwind.example")],
        Some(14),
    );
    assert_eq!(result.outcome(), Outcome::NotApplicable);
    assert!(fact(&result, "summary-nobody-left").is_some());
    assert_eq!(replayed(&result), Outcome::NotApplicable);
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
    assert!(person(&result, "w-ana").is_some(), "the failure is listed");
    let (_, rest) = fact(&result, "unlisted-leavers").unwrap();
    assert!(rest.contains("more people who left"), "{rest}");
    assert!(
        fact(&result, "summary")
            .unwrap()
            .1
            .starts_with("1501 of 1501")
    );
    assert_eq!(replayed(&result), Outcome::Failed);
}

/// Two accounts reach Gil's work email, one suspended and one that can still sign in, through a
/// primary email and an alias: neither is Gil's alone, so the test decides nothing for him.
#[test]
fn a_work_email_two_accounts_hold_decides_nothing() {
    for suspended in ["1", "2"] {
        let first = account("1", "gil@northwind.example", suspended == "1", false);
        let mut second = account("2", "gil.new@northwind.example", suspended == "2", false);
        second.aliases = vec!["Gil@Northwind.example".to_owned()];
        let result = check(
            vec![first, second],
            vec![leaver(
                "w-gil",
                Some("gil@northwind.example"),
                Some(ago(30)),
            )],
            Some(14),
        );
        assert_eq!(
            result.outcome(),
            Outcome::InsufficientEvidence,
            "{suspended}"
        );
        assert_eq!(person(&result, "w-gil").unwrap().0, "Undecided");
        assert_eq!(replayed(&result), Outcome::InsufficientEvidence);
    }
}

/// The roster, the setting and the summary come before any person who left, and the people who
/// fail before those who pass, whatever their IDs.
#[test]
fn the_summary_comes_before_the_people_and_failures_before_passes() {
    let users = vec![
        account("1", "aaron@northwind.example", true, false),
        account("2", "zed@northwind.example", false, false),
    ];
    let result = check(
        users,
        vec![
            leaver("a-aaron", Some("aaron@northwind.example"), Some(ago(30))),
            leaver("z-zed", Some("zed@northwind.example"), Some(ago(30))),
        ],
        Some(14),
    );
    let keys: Vec<&str> = result
        .observations()
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    let at = |key: &str| keys.iter().position(|found| *found == key).unwrap();
    let of = |id: &str| {
        keys.iter()
            .position(|key| key.ends_with(&format!("-{id}")))
            .unwrap()
    };
    for key in ["roster", "setting-leaver_grace_days", "summary"] {
        assert!(
            at(key) < of("z-zed").min(of("a-aaron")),
            "{key} in {keys:?}"
        );
    }
    assert!(of("z-zed") < of("a-aaron"), "{keys:?}");
}

#[test]
fn replay_refuses_a_recorded_grace_period_that_contradicts_the_outcome() {
    let users = vec![
        account("1", "cleo@northwind.example", true, false),
        account("3", "ana@northwind.example", false, false),
    ];
    let people = vec![
        leaver("w-cleo", Some("cleo@northwind.example"), Some(ago(30))),
        leaver("w-ana", Some("ana@northwind.example"), Some(ago(30))),
    ];
    let failed = check(users.clone(), people.clone(), Some(14));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(replayed(&failed), Outcome::Failed);

    let passed = check(users.clone(), people.clone(), Some(60));
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(replayed(&passed), Outcome::Passed);

    let unset = check(users, people, None);
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&unset), Outcome::InsufficientEvidence);

    // Re-addressing the failed record with 60 grace days or unset contradicts `failed`, whereas
    // updating both the grace days and the outcome replays as `passed`.
    for (label, state) in [
        (
            "60 days with failed",
            json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        ),
        ("unset with failed", json!({"state": "unset"})),
    ] {
        let contradicted = edited(&failed, |document| {
            set_recorded(document, LEAVER_GRACE_DAYS.key, state);
        });
        assert!(
            contradicted
                .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
                .is_err(),
            "{label}"
        );
    }
    let consistent_pass = edited(&failed, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 60}}),
        );
        document["outcome"] = json!("passed");
    });
    assert_eq!(
        consistent_pass
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // Re-addressing the passed record with 14 grace days or unset contradicts `passed`, whereas
    // updating both the grace days and the outcome replays as `failed`.
    for (label, state) in [
        (
            "14 days with passed",
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        ),
        ("unset with passed", json!({"state": "unset"})),
    ] {
        let contradicted = edited(&passed, |document| {
            set_recorded(document, LEAVER_GRACE_DAYS.key, state);
        });
        assert!(
            contradicted
                .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
                .is_err(),
            "{label}"
        );
    }
    let consistent_fail = edited(&passed, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        );
        document["outcome"] = json!("failed");
    });
    assert_eq!(
        consistent_fail
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .unwrap()
            .outcome,
        Outcome::Failed
    );

    // Re-addressing an unset record with 14 grace days contradicts `insufficient_evidence`.
    let unset_to_14 = edited(&unset, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        );
    });
    assert!(
        unset_to_14
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );

    // A single 30-day active leaver is not applicable with 60 days, and fails with 14 days.
    let not_applicable = check(
        vec![account("3", "ana@northwind.example", false, false)],
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        Some(60),
    );
    assert_eq!(not_applicable.outcome(), Outcome::NotApplicable);
    let na_with_14 = edited(&not_applicable, |document| {
        set_recorded(
            document,
            LEAVER_GRACE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
        );
    });
    assert!(
        na_with_14
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );
}

#[test]
fn replay_refuses_recorded_settings_that_do_not_conform() {
    // A pass whose verdict does not depend on the grace days, and an unset record whose verdict
    // does: without the conformance guard, every edit below would still match the recorded outcome.
    let passed = check(
        vec![account("1", "cleo@northwind.example", true, false)],
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_eq!(replayed(&passed), Outcome::Passed);

    let unset = check(
        vec![account("3", "ana@northwind.example", false, false)],
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        None,
    );
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(replayed(&unset), Outcome::InsufficientEvidence);

    let cases: [(&str, Bundle); 12] = [
        (
            "passed: missing leaver_grace_days",
            edited(&passed, |document| {
                document["settings"].as_array_mut().unwrap().clear();
            }),
        ),
        (
            "unset: missing leaver_grace_days",
            edited(&unset, |document| {
                document["settings"].as_array_mut().unwrap().clear();
            }),
        ),
        (
            "passed: state none",
            edited(&passed, |document| {
                set_recorded(document, LEAVER_GRACE_DAYS.key, json!({"state": "none"}));
            }),
        ),
        (
            "unset: state none",
            edited(&unset, |document| {
                set_recorded(document, LEAVER_GRACE_DAYS.key, json!({"state": "none"}));
            }),
        ),
        (
            "passed: wrong kind (names)",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "names", "names": ["14"]}}),
                );
            }),
        ),
        (
            "unset: wrong kind (names)",
            edited(&unset, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "names", "names": ["14"]}}),
                );
            }),
        ),
        (
            "passed: wrong kind (range)",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "range", "min": 1, "max": 14}}),
                );
            }),
        ),
        (
            "passed: wrong kind (label)",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({"state": "operator", "value": {"kind": "label", "label": "14"}}),
                );
            }),
        ),
        (
            "passed: made-up default",
            edited(&passed, |document| {
                set_recorded(
                    document,
                    LEAVER_GRACE_DAYS.key,
                    json!({
                        "state": "default",
                        "value": {"kind": "days", "days": 14},
                        "source": "Example baseline",
                        "version": "1",
                    }),
                );
            }),
        ),
        (
            "passed: wrong label",
            edited(&passed, |document| {
                document["settings"][0]["label"] = json!("Grace period");
            }),
        ),
        (
            "unset: wrong label",
            edited(&unset, |document| {
                document["settings"][0]["label"] = json!("Grace period");
            }),
        ),
        (
            "passed: unexpected extra setting",
            edited(&passed, |document| {
                document["settings"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"key": "other", "label": "Other", "state": "unset"}));
            }),
        ),
    ];

    let accepted: Vec<&str> = cases
        .iter()
        .filter_map(|(name, bundle)| {
            bundle
                .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
                .is_ok()
                .then_some(*name)
        })
        .collect();
    assert!(
        accepted.is_empty(),
        "replay accepted non-conforming settings: {accepted:?}"
    );
}

#[test]
fn replay_refuses_inconsistent_judged_inputs() {
    let base = check(
        vec![account("1", "cleo@northwind.example", true, false)],
        vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )],
        Some(14),
    );
    assert_eq!(base.outcome(), Outcome::Passed);
    assert_eq!(replayed(&base), Outcome::Passed);

    let cases = [
        (
            "consistent stillActive",
            json!({"passed": 1, "undecided": 0, "stillActive": {"2026-11-06": 1}}),
            "failed",
            true,
        ),
        (
            "consistent passed and undecided",
            json!({"passed": 1, "undecided": 1, "stillActive": {}}),
            "insufficient_evidence",
            true,
        ),
        (
            "stillActive entry with count 0",
            json!({"passed": 0, "undecided": 0, "stillActive": {"2026-11-06": 0}}),
            "failed",
            false,
        ),
        (
            "stillActive count 0 alongside non-zero entry",
            json!({"passed": 0, "undecided": 0, "stillActive": {"2026-11-05": 1, "2026-11-06": 0}}),
            "failed",
            false,
        ),
        (
            "passed plus stillActive overflows usize",
            json!({"passed": usize::MAX, "undecided": 0, "stillActive": {"2026-11-06": 1}}),
            "failed",
            false,
        ),
        (
            "passed plus undecided overflows usize",
            json!({"passed": usize::MAX, "undecided": 1, "stillActive": {}}),
            "insufficient_evidence",
            false,
        ),
        (
            "stillActive plus undecided overflows usize",
            json!({"passed": 0, "undecided": usize::MAX, "stillActive": {"2026-11-06": 1}}),
            "failed",
            false,
        ),
        (
            "two stillActive entries overflow usize",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {"2026-11-05": usize::MAX, "2026-11-06": 1}
            }),
            "failed",
            false,
        ),
    ];

    let wrong: Vec<&str> = cases
        .into_iter()
        .filter_map(|(name, judged, outcome, replays)| {
            let forged = edited(&base, |document| {
                document["judged"] = judged;
                document["outcome"] = json!(outcome);
            });
            (forged
                .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
                .is_ok()
                != replays)
                .then_some(name)
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "unexpected replay outcome for judged inputs: {wrong:?}"
    );
}

#[test]
fn earlier_record_with_unconfirmed_roster_still_replays_cleanly_offline() {
    let undecided = check(
        vec![account("u-ana", "ana@northwind.example", false, false)],
        vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )],
        None,
    );
    assert_eq!(
        undecided.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(undecided.blocking_settings(), [LEAVER_GRACE_DAYS.key]);
    assert_eq!(replayed(&undecided), Outcome::InsufficientEvidence);

    // Retaining blockingSettings without `setting_not_set` in coverage reasons is rejected.
    let mismatched = edited(&undecided, |document| {
        document["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
    });
    assert!(
        mismatched
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );

    // An earlier stored/exported record of the same rule version recorded `unconfirmed_roster`
    // before `setting_not_set` and `blockingSettings` existed; it still replays offline unchanged.
    let earlier = edited(&undecided, |document| {
        document["coverage"]["reasons"] = json!(["unconfirmed_roster"]);
        document.as_object_mut().unwrap().remove("blockingSettings");
    });
    let verified = earlier
        .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
        .expect("earlier unconfirmed_roster record must replay cleanly offline");
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
    assert_eq!(verified.coverage, CoverageState::Partial);
}
