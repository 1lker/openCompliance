use chrono::{DateTime, Duration, NaiveDate, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_google_workspace::{Reading, SCOPES, users::User};
use serde_json::json;

use super::{
    LEAVER_GRACE_DAYS, LEAVERS_JUDGE, LEAVERS_JUDGE_V1, LEAVERS_PARAMETERS, LEAVERS_SUSPENDED,
    LEAVERS_SUSPENDED_V1, MAX_ROSTER_AGE_DAYS, leavers_result,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        google_directory::Run,
        portable::{Bundle, FORMAT},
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
        sources: Vec::new(),
        country: None,
        candidate_id: None,
        screening: None,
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

fn roster_at(people: Vec<Person>, as_of: DateTime<Utc>) -> Recorded {
    Recorded {
        provider: Provider::Rippling,
        roster: Roster {
            as_of,
            complete: true,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn roster(people: Vec<Person>) -> Recorded {
    roster_at(people, finished() - Duration::hours(2))
}

/// The test's settings with grace days and maximum roster age set or unset.
fn settings_with(grace_days: Option<u16>, max_age_days: Option<u16>) -> Settings {
    let mut settings = Settings::defaults(LEAVERS_PARAMETERS.parameters);
    if let Some(days) = grace_days {
        settings = settings.with(LEAVER_GRACE_DAYS.key, Value::Days { days });
    }
    if let Some(days) = max_age_days {
        settings = settings.with(MAX_ROSTER_AGE_DAYS.key, Value::Days { days });
    }
    settings
}

/// The test's settings with the grace days set to `days` (or unset) and a fresh roster age limit.
fn grace(days: Option<u16>) -> Settings {
    settings_with(days, Some(7))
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
        check_id: format!("{}-{}", LEAVERS_SUSPENDED.check_prefix, hex_lower(digest)),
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

    let roster_as_of = (finished() - Duration::hours(2)).to_rfc3339();
    let cases = [
        (
            "consistent stillActive",
            json!({
                "passed": 1,
                "undecided": 0,
                "stillActive": {"2026-11-06": 1},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            true,
        ),
        (
            "consistent passed and undecided",
            json!({
                "passed": 1,
                "undecided": 1,
                "stillActive": {},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "insufficient_evidence",
            true,
        ),
        (
            "stillActive entry with count 0",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {"2026-11-06": 0},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            false,
        ),
        (
            "stillActive count 0 alongside non-zero entry",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {"2026-11-05": 1, "2026-11-06": 0},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            false,
        ),
        (
            "passed plus stillActive overflows usize",
            json!({
                "passed": usize::MAX,
                "undecided": 0,
                "stillActive": {"2026-11-06": 1},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            false,
        ),
        (
            "passed plus undecided overflows usize",
            json!({
                "passed": usize::MAX,
                "undecided": 1,
                "stillActive": {},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "insufficient_evidence",
            false,
        ),
        (
            "stillActive plus undecided overflows usize",
            json!({
                "passed": 0,
                "undecided": usize::MAX,
                "stillActive": {"2026-11-06": 1},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            false,
        ),
        (
            "two stillActive entries overflow usize",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {"2026-11-05": usize::MAX, "2026-11-06": 1},
                "rosterAsOf": roster_as_of,
                "evaluated": true,
            }),
            "failed",
            false,
        ),
        (
            "forged complete coverage with missing rosterAsOf and insufficient_evidence",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {},
            }),
            "insufficient_evidence",
            false,
        ),
        (
            "missing rosterAsOf with evaluated true",
            json!({
                "passed": 1,
                "undecided": 0,
                "stillActive": {},
                "evaluated": true,
            }),
            "passed",
            false,
        ),
        (
            "fresh rosterAsOf with evaluated false",
            json!({
                "passed": 0,
                "undecided": 0,
                "stillActive": {},
                "rosterAsOf": roster_as_of,
                "evaluated": false,
            }),
            "insufficient_evidence",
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

#[test]
fn stale_complete_roster_is_insufficient_evidence_and_rejects_forged_max_age_replay() {
    let granted = granted();
    let reading = Reading {
        users: Ok(vec![account("1", "cleo@northwind.example", true, false)]),
        policies: Ok(Vec::new()),
    };
    let people = vec![leaver(
        "w-cleo",
        Some("cleo@northwind.example"),
        Some(ago(30)),
    )];

    // Exact boundary (7 days old with limit 7) is fresh and passes.
    let at_boundary = leavers_result(
        &run(&granted),
        &reading,
        Some(&roster_at(people.clone(), finished() - Duration::days(7))),
        &settings_with(Some(14), Some(7)),
    );
    assert_eq!(at_boundary.outcome(), Outcome::Passed);
    assert_eq!(replayed(&at_boundary), Outcome::Passed);

    // 7 days + 1 second old with limit 7 is stale -> insufficient_evidence naming source, as_of,
    // and age limit, without judging leavers.
    let stale_as_of = finished() - Duration::days(7) - Duration::seconds(1);
    let stale = leavers_result(
        &run(&granted),
        &reading,
        Some(&roster_at(people, stale_as_of)),
        &settings_with(Some(14), Some(7)),
    );
    assert_eq!(stale.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(stale.collection().coverage.state(), CoverageState::Unknown);
    assert_eq!(
        stale.collection().coverage.reasons(),
        [CoverageReason::SourceUnavailable]
    );
    let (gap_label, gap_detail) = fact(&stale, "evidence-gap-roster-age").unwrap();
    assert_eq!(gap_label, "Evidence gap");
    assert!(gap_detail.contains("Rippling"), "{gap_detail}");
    assert!(gap_detail.contains("29 Nov 2026"), "{gap_detail}");
    assert!(gap_detail.contains("7 days"), "{gap_detail}");
    assert!(person(&stale, "w-cleo").is_none());
    assert!(fact(&stale, "roster").is_some());
    assert_eq!(replayed(&stale), Outcome::InsufficientEvidence);

    // Tampering max_roster_age_days higher on a stale unevaluated bundle is rejected.
    let raised_limit = edited(&stale, |document| {
        set_recorded(
            document,
            MAX_ROSTER_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 30}}),
        );
    });
    assert!(
        raised_limit
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );

    // Tampering max_roster_age_days to 0 is rejected (positive days only).
    let zero_limit = edited(&at_boundary, |document| {
        set_recorded(
            document,
            MAX_ROSTER_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 0}}),
        );
    });
    assert!(
        zero_limit
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );

    // Tampering max_roster_age_days lower on a passing bundle so the roster becomes stale is rejected.
    let lowered_limit = edited(&at_boundary, |document| {
        set_recorded(
            document,
            MAX_ROSTER_AGE_DAYS.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 3}}),
        );
    });
    assert!(
        lowered_limit
            .replay_judged([LEAVERS_SUSPENDED], &[LEAVERS_JUDGE])
            .is_err()
    );
}

#[test]
fn unset_max_roster_age_days_blocks_verdict_even_when_leavers_pass_or_fail() {
    let granted = granted();
    let users = vec![
        account("1", "cleo@northwind.example", true, false),
        account("3", "ana@northwind.example", false, false),
    ];
    let reading = Reading {
        users: Ok(users),
        policies: Ok(Vec::new()),
    };

    // Passing leaver with grace set, max_roster_age_days unset -> InsufficientEvidence + SettingNotSet.
    let unset_max_only = leavers_result(
        &run(&granted),
        &reading,
        Some(&roster(vec![leaver(
            "w-cleo",
            Some("cleo@northwind.example"),
            Some(ago(30)),
        )])),
        &settings_with(Some(14), None),
    );
    assert_eq!(unset_max_only.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        unset_max_only.collection().coverage.state(),
        CoverageState::Partial
    );
    assert_eq!(
        unset_max_only.collection().coverage.reasons(),
        [CoverageReason::SettingNotSet]
    );
    assert_eq!(
        unset_max_only.blocking_settings(),
        [MAX_ROSTER_AGE_DAYS.key]
    );
    assert!(fact(&unset_max_only, "evidence-gap-max-roster-age").is_some());
    assert_eq!(
        person(&unset_max_only, "w-cleo").unwrap().0,
        "Account suspended"
    );
    assert_eq!(replayed(&unset_max_only), Outcome::InsufficientEvidence);

    // Active leaver past grace with max_roster_age_days unset -> still InsufficientEvidence + SettingNotSet.
    let active_unset_max = leavers_result(
        &run(&granted),
        &reading,
        Some(&roster(vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )])),
        &settings_with(Some(14), None),
    );
    assert_eq!(active_unset_max.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        active_unset_max.blocking_settings(),
        [MAX_ROSTER_AGE_DAYS.key]
    );
    assert_eq!(replayed(&active_unset_max), Outcome::InsufficientEvidence);

    // Both grace and max_roster_age_days unset when active leaver waits -> both blocking in order.
    let both_unset = leavers_result(
        &run(&granted),
        &reading,
        Some(&roster(vec![leaver(
            "w-ana",
            Some("ana@northwind.example"),
            Some(ago(30)),
        )])),
        &settings_with(None, None),
    );
    assert_eq!(both_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        both_unset.blocking_settings(),
        [LEAVER_GRACE_DAYS.key, MAX_ROSTER_AGE_DAYS.key]
    );
    assert!(fact(&both_unset, "evidence-gap-grace-days").is_some());
    assert!(fact(&both_unset, "evidence-gap-max-roster-age").is_some());
    assert_eq!(replayed(&both_unset), Outcome::InsufficientEvidence);
}

#[test]
fn historical_v1_records_replay_offline_and_reject_v2_fields() {
    let at_time = finished();
    let v1_doc = json!({
        "rule": {
            "id": LEAVERS_SUSPENDED_V1.id,
            "version": LEAVERS_SUSPENDED_V1.version,
            "provider": "google_workspace",
            "permissions": LEAVERS_SUSPENDED_V1.permissions,
        },
        "target": {
            "id": "Cfixture",
            "name": "Google Workspace Cfixture",
        },
        "run": {
            "requestedScope": ["Cfixture"],
            "windowFrom": null,
            "asOf": at_time.to_rfc3339(),
            "collectorVersion": "google-directory@1",
            "startedAt": at("2026-12-06T10:00:00Z").to_rfc3339(),
            "finishedAt": at_time.to_rfc3339(),
        },
        "coverage": {
            "state": "complete",
            "reasons": [],
        },
        "outcome": "passed",
        "observations": [],
        "settings": [
            {
                "key": LEAVER_GRACE_DAYS.key,
                "label": LEAVER_GRACE_DAYS.label,
                "state": "operator",
                "value": {"kind": "days", "days": 14},
            }
        ],
        "judged": {
            "passed": 1,
            "undecided": 0,
            "stillActive": {},
        },
    });
    let verified = exported(v1_doc.clone())
        .replay_judged(
            [LEAVERS_SUSPENDED, LEAVERS_SUSPENDED_V1],
            &[LEAVERS_JUDGE, LEAVERS_JUDGE_V1],
        )
        .expect("historical @1 record must replay cleanly offline");
    assert_eq!(verified.outcome, Outcome::Passed);

    // @1 judge rejects @2-only fields (`rosterAsOf`, `evaluated`).
    let mut with_v2_field = v1_doc;
    with_v2_field["judged"]["evaluated"] = json!(true);
    assert!(
        exported(with_v2_field)
            .replay_judged(
                [LEAVERS_SUSPENDED, LEAVERS_SUSPENDED_V1],
                &[LEAVERS_JUDGE, LEAVERS_JUDGE_V1],
            )
            .is_err()
    );
}

#[test]
fn replay_refuses_forged_complete_coverage_and_future_roster_timestamps() {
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

    let unevaluated = json!({
        "passed": 0,
        "undecided": 0,
        "stillActive": {},
    });
    let stale_as_of = (finished() - Duration::days(30)).to_rfc3339();
    let fresh_as_of = (finished() - Duration::hours(1)).to_rfc3339();
    let future_by_one_second = (finished() + Duration::seconds(1)).to_rfc3339();
    let far_future = "2099-01-01T00:00:00Z";

    let forged_cases: Vec<(&str, Bundle)> = vec![
        (
            "Complete + not_applicable with missing rosterAsOf and max_roster_age_days=7",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("not_applicable");
                document["judged"] = unevaluated.clone();
            }),
        ),
        (
            "Complete + not_applicable with missing rosterAsOf and max_roster_age_days=unset",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("not_applicable");
                document["judged"] = unevaluated.clone();
                set_recorded(document, MAX_ROSTER_AGE_DAYS.key, json!({"state": "unset"}));
            }),
        ),
        (
            "Complete + insufficient_evidence with missing rosterAsOf and max_roster_age_days=7",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("insufficient_evidence");
                document["judged"] = unevaluated.clone();
            }),
        ),
        (
            "Complete + insufficient_evidence with missing rosterAsOf and max_roster_age_days=unset",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("insufficient_evidence");
                document["judged"] = unevaluated;
                set_recorded(document, MAX_ROSTER_AGE_DAYS.key, json!({"state": "unset"}));
            }),
        ),
        (
            "Complete + insufficient_evidence with stale rosterAsOf",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("insufficient_evidence");
                document["judged"] = json!({
                    "passed": 0,
                    "undecided": 0,
                    "stillActive": {},
                    "rosterAsOf": stale_as_of,
                    "evaluated": false,
                });
            }),
        ),
        (
            "Complete + insufficient_evidence with max_roster_age_days=unset and evaluated=true",
            edited(&base, |document| {
                document["coverage"] = json!({"state": "complete", "reasons": []});
                document["outcome"] = json!("insufficient_evidence");
                document["judged"] = json!({
                    "passed": 1,
                    "undecided": 0,
                    "stillActive": {},
                    "rosterAsOf": fresh_as_of,
                    "evaluated": true,
                });
                set_recorded(document, MAX_ROSTER_AGE_DAYS.key, json!({"state": "unset"}));
            }),
        ),
        (
            "future rosterAsOf (+1s beyond finishedAt)",
            edited(&base, |document| {
                document["judged"]["rosterAsOf"] = json!(future_by_one_second);
            }),
        ),
        (
            "far-future rosterAsOf (2099-01-01T00:00:00Z)",
            edited(&base, |document| {
                document["judged"]["rosterAsOf"] = json!(far_future);
            }),
        ),
    ];

    let accepted: Vec<&str> = forged_cases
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
        "replay accepted forged @2 bundles: {accepted:?}"
    );
}
