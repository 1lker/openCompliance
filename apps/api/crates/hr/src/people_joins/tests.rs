use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde_json::{Value, json};

use super::{
    parser::{
        ImportParseError, RawScreeningRecord, RawTrainingRecord, ScreeningRecord, ScreeningStatus,
        parse_screening_csv, parse_screening_records, parse_training_csv, parse_training_records,
        valid_work_email,
    },
    rules::{
        ACCEPTED_OUTCOMES, ApiTrainingSnapshot, BACKGROUND_CHECK_BEFORE_START,
        BACKGROUND_CHECK_PARAMS, BackgroundCheckJudgedInputs, EXEMPT_ROLES_OR_COUNTRIES,
        ImportState, JUDGES, LOOKBACK_DAYS, MATCH_KEY, MAX_UNMATCHED_RECORDS, RECURRENCE_DAYS,
        RULES, Receipt, RecordedRoster, RunInputs, RunSettings, SELECTED_TRAINING_CONTENT,
        START_DATE_TOLERANCE_DAYS, TRAINING_ANNUAL_PARAMS, TRAINING_COMPLETED_ANNUALLY,
        TRAINING_COMPLETED_ON_HIRE, TRAINING_DUE_DAYS, TRAINING_ON_HIRE_PARAMS,
        TrainingAnnualJudgedInputs, TrainingOnHireJudgedInputs, evaluate_background_check,
        evaluate_run, evaluate_training_annual, evaluate_training_on_hire,
    },
};
use crate::{
    connector_contract::{
        CoverageReason, CoverageState, Outcome, Provider,
        portable::{self, Bundle},
    },
    hr_roster::{
        ConflictKind, Person, PersonConflict, PersonScreening, PersonSource, Roster, Status,
    },
    limits,
    test_settings::{Settings, Value as SettingValue},
    training_roster::{TrainingRecord, TrainingSnapshot, TrainingStatus},
};

fn utc(year: i32, month: u32, day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(year, month, day, 12, 0, 0).unwrap()
}

fn date(year: i32, month: u32, day: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(year, month, day).unwrap()
}

fn person(id: &str, email: &str, status: Status, start_date: Option<NaiveDate>) -> Person {
    Person {
        id: id.to_owned(),
        status,
        source_status: match status {
            Status::Active => "Active".to_owned(),
            Status::NotStarted => "NotStarted".to_owned(),
            Status::Leaver => "Terminated".to_owned(),
            Status::Other => "Sabbatical".to_owned(),
        },
        start_date,
        end_date: None,
        work_email: Some(email.to_owned()),
        manager_id: None,
        department: Some("Engineering".to_owned()),
        title: Some("Software Engineer".to_owned()),
        sources: Vec::new(),
        country: Some("US".to_owned()),
        candidate_id: Some(format!("cand-{id}")),
        screening: None,
    }
}

fn roster(as_of: DateTime<Utc>, complete: bool, people: Vec<Person>) -> RecordedRoster {
    RecordedRoster {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of,
            complete,
            people,
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    }
}

fn bg_settings(
    lookback: u16,
    tolerance: u16,
    accepted: &[&str],
    exempt: &[&str],
    match_key: &str,
    max_unmatched: u32,
) -> Settings {
    Settings::defaults(BACKGROUND_CHECK_PARAMS)
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            LOOKBACK_DAYS.key,
            SettingValue::Days { days: lookback },
        )
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            START_DATE_TOLERANCE_DAYS.key,
            SettingValue::Days { days: tolerance },
        )
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            ACCEPTED_OUTCOMES.key,
            SettingValue::Names {
                names: accepted.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            SettingValue::Names {
                names: exempt.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            MATCH_KEY.key,
            SettingValue::Label {
                label: match_key.to_owned(),
            },
        )
        .with_for(
            BACKGROUND_CHECK_PARAMS,
            MAX_UNMATCHED_RECORDS.key,
            SettingValue::Count {
                count: max_unmatched,
            },
        )
}

fn hire_settings(
    lookback: u16,
    due_days: u16,
    selected: &[&str],
    exempt: &[&str],
    max_unmatched: u32,
) -> Settings {
    Settings::defaults(TRAINING_ON_HIRE_PARAMS)
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            LOOKBACK_DAYS.key,
            SettingValue::Days { days: lookback },
        )
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            TRAINING_DUE_DAYS.key,
            SettingValue::Days { days: due_days },
        )
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            SELECTED_TRAINING_CONTENT.key,
            SettingValue::Names {
                names: selected.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            SettingValue::Names {
                names: exempt.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            MAX_UNMATCHED_RECORDS.key,
            SettingValue::Count {
                count: max_unmatched,
            },
        )
}

fn annual_settings(
    recurrence: u16,
    selected: &[&str],
    exempt: &[&str],
    max_unmatched: u32,
) -> Settings {
    Settings::defaults(TRAINING_ANNUAL_PARAMS)
        .with_for(
            TRAINING_ANNUAL_PARAMS,
            RECURRENCE_DAYS.key,
            SettingValue::Days { days: recurrence },
        )
        .with_for(
            TRAINING_ANNUAL_PARAMS,
            SELECTED_TRAINING_CONTENT.key,
            SettingValue::Names {
                names: selected.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            TRAINING_ANNUAL_PARAMS,
            EXEMPT_ROLES_OR_COUNTRIES.key,
            SettingValue::Names {
                names: exempt.iter().map(|s| (*s).to_owned()).collect(),
            },
        )
        .with_for(
            TRAINING_ANNUAL_PARAMS,
            MAX_UNMATCHED_RECORDS.key,
            SettingValue::Count {
                count: max_unmatched,
            },
        )
}

fn screening_complete(records: Vec<ScreeningRecord>) -> ImportState<ScreeningRecord> {
    ImportState::Complete {
        source_name: "Checkr export".to_owned(),
        imported_at: utc(2026, 3, 15),
        records,
    }
}

fn readdress(mut bundle: Bundle) -> Bundle {
    use sha2::{Digest, Sha256};

    let mut document = bundle.record.clone();
    document.sort_all_objects();
    let digest = Sha256::digest(serde_json::to_vec(&document).unwrap());
    let rule_id = bundle.record["rule"]["id"].as_str().unwrap();
    let prefix = RULES
        .iter()
        .find(|rule| rule.id == rule_id)
        .unwrap()
        .check_prefix;
    bundle.check_id = format!("{prefix}-{digest:x}");
    bundle
}

#[test]
fn background_check_covers_timing_outcomes_pending_exempt_unmatched_and_hris_fields() {
    let now = utc(2026, 3, 20);
    let r = roster(
        utc(2026, 3, 19),
        true,
        vec![person(
            "emp-1",
            "alice@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        )],
    );
    let settings = bg_settings(90, 5, &["clear"], &[], "work_email", 1);

    // 1. On-time completed with accepted outcome -> Passed
    let on_time = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 8)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(on_time.outcome(), Outcome::Passed);
    assert_eq!(
        on_time.collection().coverage.state(),
        CoverageState::Complete
    );

    // 2. Within tolerance (start + 3 <= start + 5) -> Passed
    let within_tol = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-2".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 13)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(within_tol.outcome(), Outcome::Passed);

    // 3. Late (start + 6 > start + 5) -> Failed
    let late = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-3".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 16)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(late.outcome(), Outcome::Failed);

    // 4. Rejected outcome -> Failed
    let rejected = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-4".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("consider".to_owned()),
            completed_on: Some(date(2026, 3, 8)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(rejected.outcome(), Outcome::Failed);

    // 5. Pending within tolerance (start 2026-03-18, today 2026-03-20 -> 2 <= 5) -> InsufficientEvidence
    let recent_roster = roster(
        utc(2026, 3, 19),
        true,
        vec![person(
            "emp-2",
            "bob@example.test",
            Status::Active,
            Some(date(2026, 3, 18)),
        )],
    );
    let pending_within = evaluate_background_check(
        "ws-1",
        Some(&recent_roster),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("bob@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-5".to_owned()),
            status: ScreeningStatus::Pending,
            outcome_category: None,
            completed_on: None,
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(pending_within.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        pending_within.collection().coverage.state(),
        CoverageState::Complete
    );

    // 6. Pending past tolerance (start 2026-03-10, today 2026-03-20 -> 10 > 5) -> Failed
    let pending_past = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-6".to_owned()),
            status: ScreeningStatus::Pending,
            outcome_category: None,
            completed_on: None,
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(pending_past.outcome(), Outcome::Failed);

    // 7. Missing screening record within max_unmatched_records (1 <= 1) -> Failed,
    //    plus unmatched screening row reported on both sides.
    let missing_within_limit = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("other@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-orphan".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(missing_within_limit.outcome(), Outcome::Failed);
    assert!(
        missing_within_limit
            .observations()
            .iter()
            .any(|o| o.key == "unmatched-screening-0" && o.detail.contains("chk-orphan"))
    );

    // 8. Missing screening records exceeding max_unmatched_records (2 > 1) -> InsufficientEvidence
    let two_joiners = roster(
        utc(2026, 3, 19),
        true,
        vec![
            person(
                "emp-1",
                "alice@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
            person(
                "emp-2",
                "bob@example.test",
                Status::Active,
                Some(date(2026, 3, 12)),
            ),
        ],
    );
    let missing_over_limit = evaluate_background_check(
        "ws-1",
        Some(&two_joiners),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("someone-else@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-other".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(missing_over_limit.outcome(), Outcome::InsufficientEvidence);

    // 9. Exempt role/country -> excluded (all exempt => NotApplicable)
    let mut german_contractor = person(
        "emp-de",
        "hans@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    german_contractor.country = Some("DE".to_owned());
    let exempt_settings = bg_settings(90, 0, &["clear"], &["country:DE"], "work_email", 0);
    let exempt_result = evaluate_background_check(
        "ws-1",
        Some(&roster(utc(2026, 3, 19), true, vec![german_contractor])),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("other@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-x".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &exempt_settings,
        now,
        now,
    );
    assert_eq!(exempt_result.outcome(), Outcome::NotApplicable);

    // 10. HRIS person.screening fields join (ImportState::Missing!) -> Passed and Failed
    let mut with_hris_ok = person(
        "emp-h1",
        "hris-ok@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    with_hris_ok.screening = Some(PersonScreening {
        record_id: Some("hris-chk-1".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    });
    let hris_pass = evaluate_background_check(
        "ws-1",
        Some(&roster(utc(2026, 3, 19), true, vec![with_hris_ok])),
        &ImportState::Missing,
        &settings,
        now,
        now,
    );
    assert_eq!(hris_pass.outcome(), Outcome::Passed);

    let mut with_hris_bad = person(
        "emp-h2",
        "hris-bad@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    with_hris_bad.screening = Some(PersonScreening {
        record_id: Some("hris-chk-2".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("adverse".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    });
    let hris_fail = evaluate_background_check(
        "ws-1",
        Some(&roster(utc(2026, 3, 19), true, vec![with_hris_bad])),
        &ImportState::Missing,
        &settings,
        now,
        now,
    );
    assert_eq!(hris_fail.outcome(), Outcome::Failed);

    // 11. Match by candidate_id
    let cand_settings = bg_settings(90, 0, &["clear"], &[], "candidate_id", 0);
    let cand_pass = evaluate_background_check(
        "ws-1",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-emp-1".to_owned()),
            person_id: None,
            record_id: Some("chk-cand".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 10)),
        }]),
        &cand_settings,
        now,
        now,
    );
    assert_eq!(cand_pass.outcome(), Outcome::Passed);
}

#[test]
fn background_check_fails_closed_on_incomplete_all_conflicting_or_bad_sources() {
    let now = utc(2026, 3, 20);
    let settings = bg_settings(90, 5, &["clear"], &[], "work_email", 1);
    let valid_import = screening_complete(vec![ScreeningRecord {
        work_email: Some("alice@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-1".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 1)),
    }]);

    // Incomplete HR roster -> InsufficientEvidence (SourceUnavailable)
    let incomplete_roster = roster(utc(2026, 3, 19), false, Vec::new());
    let res = evaluate_background_check(
        "ws-1",
        Some(&incomplete_roster),
        &valid_import,
        &settings,
        now,
        now,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        res.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );

    // All-conflicting multi-HR roster (people empty, conflicts non-empty) ->
    // InsufficientEvidence with hr-roster-conflict-0, NOT "lists nobody"!
    let conflicting_roster = RecordedRoster {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: utc(2026, 3, 19),
            complete: true,
            people: Vec::new(),
            sources: Vec::new(),
            conflicts: vec![PersonConflict {
                work_email: "alice@example.test".to_owned(),
                kind: ConflictKind::ConflictingStartDate,
                records: vec![
                    PersonSource {
                        provider: Provider::Bamboohr,
                        person_id: "b-1".to_owned(),
                        status: Status::Active,
                        source_status: "Active".to_owned(),
                        start_date: Some(date(2026, 3, 1)),
                        end_date: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                    },
                ],
            }],
        },
    };
    let conflict_res = evaluate_background_check(
        "ws-1",
        Some(&conflicting_roster),
        &valid_import,
        &settings,
        now,
        now,
    );
    assert_eq!(conflict_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conflict_res
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    assert!(
        !conflict_res
            .observations()
            .iter()
            .any(|o| o.detail.contains("lists nobody"))
    );

    // Unparseable screening import -> InsufficientEvidence (SourceUnavailable)
    let good_roster = roster(
        utc(2026, 3, 19),
        true,
        vec![person(
            "emp-1",
            "alice@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        )],
    );
    let bad_file = evaluate_background_check(
        "ws-1",
        Some(&good_roster),
        &ImportState::Unparseable {
            source_name: "corrupt.csv".to_owned(),
        },
        &settings,
        now,
        now,
    );
    assert_eq!(bad_file.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        bad_file.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
}

#[test]
fn training_on_hire_covers_timing_due_window_unmatched_content_filter_and_bad_imports() {
    let now = utc(2026, 3, 30);
    let joiner_old = person(
        "emp-1",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 2, 1)),
    );
    let joiner_new = person(
        "emp-2",
        "bob@example.test",
        Status::Active,
        Some(date(2026, 3, 25)),
    );
    let parsed_on_time = parse_training_csv(
        b"work_email,enrollment_id,campaign_name,status,completed_on\n\
          alice@example.test,enr-1,Security Onboarding,Completed,2026-02-15\n\
          alice@example.test,enr-cancel,Security Onboarding,Cancelled,\n",
    )
    .unwrap();
    let import_on_time = ImportState::Complete {
        source_name: "KnowBe4 CSV".to_owned(),
        imported_at: utc(2026, 3, 29),
        records: parsed_on_time.records,
    };

    // 1. Completed on time + joiner within due window (NotDueYet, not counted as unmatched) -> Passed
    let settings = hire_settings(90, 30, &["Security Onboarding"], &[], 0);
    let pass = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(
            utc(2026, 3, 29),
            true,
            vec![joiner_old.clone(), joiner_new.clone()],
        )),
        &import_on_time,
        &settings,
        now,
        now,
    );
    assert_eq!(pass.outcome(), Outcome::Passed);

    // 2. Completed late (40 days > 30 days) -> Failed
    let parsed_late = parse_training_csv(
        b"work_email,campaign_name,status,completed_on\n\
          alice@example.test,Security Onboarding,Completed,2026-03-13\n",
    )
    .unwrap();
    let late = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &ImportState::Complete {
            source_name: "KnowBe4 CSV".to_owned(),
            imported_at: utc(2026, 3, 29),
            records: parsed_late.records,
        },
        &settings,
        now,
        now,
    );
    assert_eq!(late.outcome(), Outcome::Failed);

    // 3. Never enrolled past due: within max_unmatched -> Failed; exceeding -> InsufficientEvidence
    let parsed_other = parse_training_csv(
        b"work_email,campaign_name,status,completed_on\n\
          unrelated@example.test,Security Onboarding,Completed,2026-02-10\n",
    )
    .unwrap();
    let other_import = ImportState::Complete {
        source_name: "KnowBe4 CSV".to_owned(),
        imported_at: utc(2026, 3, 29),
        records: parsed_other.records,
    };
    let settings_allow_1 = hire_settings(90, 30, &["Security Onboarding"], &[], 1);
    let never_enrolled_fail = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &other_import,
        &settings_allow_1,
        now,
        now,
    );
    assert_eq!(never_enrolled_fail.outcome(), Outcome::Failed);
    let never_enrolled_over = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &other_import,
        &settings,
        now,
        now,
    );
    assert_eq!(never_enrolled_over.outcome(), Outcome::InsufficientEvidence);

    // 4. selected_training_content unset -> SettingNotSet vs confirmed none -> accepts any
    let unset_selected = Settings::defaults(TRAINING_ON_HIRE_PARAMS)
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            LOOKBACK_DAYS.key,
            SettingValue::Days { days: 90 },
        )
        .with_for(
            TRAINING_ON_HIRE_PARAMS,
            TRAINING_DUE_DAYS.key,
            SettingValue::Days { days: 30 },
        );
    let blocked = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &import_on_time,
        &unset_selected,
        now,
        now,
    );
    assert_eq!(blocked.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(blocked.blocking_settings(), &["selected_training_content"]);

    let accept_any = hire_settings(90, 30, &[], &[], 0);
    let any_pass = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &import_on_time,
        &accept_any,
        now,
        now,
    );
    assert_eq!(any_pass.outcome(), Outcome::Passed);

    // 5. Empty or unparseable training import -> InsufficientEvidence
    let empty_import = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old.clone()])),
        &ImportState::Complete {
            source_name: "empty.csv".to_owned(),
            imported_at: utc(2026, 3, 29),
            records: Vec::new(),
        },
        &settings,
        now,
        now,
    );
    assert_eq!(empty_import.outcome(), Outcome::InsufficientEvidence);
    let unparseable = evaluate_training_on_hire(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner_old])),
        &ImportState::Unparseable {
            source_name: "bad.csv".to_owned(),
        },
        &settings,
        now,
        now,
    );
    assert_eq!(unparseable.outcome(), Outcome::InsufficientEvidence);
}

#[test]
fn training_annual_covers_recurrence_tenure_knowbe4_api_and_incomplete_snapshot() {
    let now = utc(2026, 3, 30);
    let tenured = person(
        "emp-tenured",
        "tenured@example.test",
        Status::Active,
        Some(date(2024, 1, 1)),
    );
    let under_tenure = person(
        "emp-new",
        "new@example.test",
        Status::Active,
        Some(date(2026, 1, 15)),
    );
    let r = roster(
        utc(2026, 3, 29),
        true,
        vec![tenured.clone(), under_tenure.clone()],
    );
    let settings = annual_settings(365, &[], &[], 1);

    // 1. KnowBe4 API snapshot within recurrence (under-tenure person excluded) -> Passed
    let api_current = vec![ApiTrainingSnapshot {
        provider: Provider::Knowbe4,
        snapshot: TrainingSnapshot {
            as_of: utc(2026, 3, 29),
            complete: true,
            records: vec![TrainingRecord {
                work_email: "tenured@example.test".to_owned(),
                record_id: "kb4-1".to_owned(),
                content_name: Some("Annual Security 2026".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 1, 10)),
            }],
        },
    }];
    let pass = evaluate_training_annual(
        "ws-1",
        Some(&r),
        &ImportState::Missing,
        &api_current,
        &settings,
        now,
        now,
    );
    assert_eq!(pass.outcome(), Outcome::Passed);

    // 2. Expired completion (> 365 days ago) -> Failed
    let api_expired = vec![ApiTrainingSnapshot {
        provider: Provider::Knowbe4,
        snapshot: TrainingSnapshot {
            as_of: utc(2026, 3, 29),
            complete: true,
            records: vec![TrainingRecord {
                work_email: "tenured@example.test".to_owned(),
                record_id: "kb4-old".to_owned(),
                content_name: Some("Annual Security 2024".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2024, 10, 1)),
            }],
        },
    }];
    let expired = evaluate_training_annual(
        "ws-1",
        Some(&r),
        &ImportState::Missing,
        &api_expired,
        &settings,
        now,
        now,
    );
    assert_eq!(expired.outcome(), Outcome::Failed);

    // 3. Only under-tenure active person -> NotApplicable
    let only_new = evaluate_training_annual(
        "ws-1",
        Some(&roster(utc(2026, 3, 29), true, vec![under_tenure])),
        &ImportState::Missing,
        &api_current,
        &settings,
        now,
        now,
    );
    assert_eq!(only_new.outcome(), Outcome::NotApplicable);

    // 4. Incomplete KnowBe4 snapshot (failed or anonymized run) -> InsufficientEvidence even with
    //    a complete manual CSV!
    let manual_csv = parse_training_csv(
        b"work_email,content_name,status,completed_on\n\
          tenured@example.test,Annual Security 2026,completed,2026-02-01\n",
    )
    .unwrap();
    let incomplete_api = vec![ApiTrainingSnapshot {
        provider: Provider::Knowbe4,
        snapshot: TrainingSnapshot {
            as_of: utc(2026, 3, 29),
            complete: false,
            records: Vec::new(),
        },
    }];
    let fail_closed = evaluate_training_annual(
        "ws-1",
        Some(&r),
        &ImportState::Complete {
            source_name: "Manual CSV".to_owned(),
            imported_at: utc(2026, 3, 29),
            records: manual_csv.records,
        },
        &incomplete_api,
        &settings,
        now,
        now,
    );
    assert_eq!(fail_closed.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        fail_closed.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
}

#[test]
fn parser_and_receipts_strip_all_sensitive_columns_and_never_leak_cell_values() {
    let sentinels = [
        "SENTINEL_PERSONAL_EMAIL@private.invalid",
        "SENTINEL_SSN_999_00_1234",
        "SENTINEL_DOB_1988_04_12",
        "https://vendor.invalid/SENTINEL_REPORT_URL",
        "SENTINEL_CRIMINAL_HISTORY_NOTE",
        "SENTINEL_HOME_ADDRESS_42_OAK",
        "SENTINEL_FULL_LEGAL_NAME",
    ];
    let screening_csv = format!(
        "work_email,personal_email,ssn,dob,report_url,criminal_history,home_address,full_name,record_id,status,outcome_category,completed_on\n\
         alice@example.test,{},{},{},{},{},{},{},chk-101,completed,clear,2026-03-01\n",
        sentinels[0],
        sentinels[1],
        sentinels[2],
        sentinels[3],
        sentinels[4],
        sentinels[5],
        sentinels[6],
    );
    let parsed_screening = parse_screening_csv(screening_csv.as_bytes()).unwrap();
    let training_csv = format!(
        "work_email,personal_email,ssn,dob,home_address,full_name,record_id,campaign_name,status,completed_on\n\
         alice@example.test,{},{},{},{},{},enr-101,Security Onboarding,completed,2026-03-11\n",
        sentinels[0], sentinels[1], sentinels[2], sentinels[5], sentinels[6],
    );
    let parsed_training = parse_training_csv(training_csv.as_bytes()).unwrap();

    let now = utc(2026, 3, 20);
    let inputs = RunInputs {
        roster: Some(roster(
            utc(2026, 3, 19),
            true,
            vec![person(
                "emp-1",
                "alice@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            )],
        )),
        screening_import: ImportState::Complete {
            source_name: "Screening CSV".to_owned(),
            imported_at: utc(2026, 3, 19),
            records: parsed_screening.records.clone(),
        },
        training_import: ImportState::Complete {
            source_name: "Training CSV".to_owned(),
            imported_at: utc(2026, 3, 19),
            records: parsed_training.records.clone(),
        },
        api_training_snapshots: Vec::new(),
    };
    let bg = bg_settings(90, 0, &["clear"], &[], "work_email", 0);
    let hire = hire_settings(90, 30, &[], &[], 0);
    let annual = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg,
        training_on_hire: &hire,
        training_annual: &annual,
    };
    let evaluated = evaluate_run("ws-privacy", &inputs, run_settings, now, now);
    let receipt = Receipt::from_evaluated("ws-privacy", now, now, inputs, run_settings, &evaluated);

    let serialized_artifacts = [
        serde_json::to_string(&parsed_screening.records).unwrap(),
        serde_json::to_string(&parsed_training.records).unwrap(),
        serde_json::to_string(&receipt).unwrap(),
        serde_json::to_string(
            &portable::export("ws-privacy", &evaluated.background_check).unwrap(),
        )
        .unwrap(),
        serde_json::to_string(
            &portable::export("ws-privacy", &evaluated.training_on_hire).unwrap(),
        )
        .unwrap(),
        serde_json::to_string(&portable::export("ws-privacy", &evaluated.training_annual).unwrap())
            .unwrap(),
    ];
    for artifact in &serialized_artifacts {
        for sentinel in &sentinels {
            assert!(
                !artifact.contains(sentinel),
                "sensitive sentinel {sentinel} leaked into artifact"
            );
        }
    }

    // Parse error with URL in record_id or invalid date never echoes raw cell values.
    let bad_url_csv =
        b"work_email,record_id,status,outcome_category,completed_on\nalice@example.test,https://secret.invalid/report/42,completed,clear,2026-03-01\n";
    let err = parse_screening_csv(bad_url_csv).unwrap_err();
    assert_eq!(err, ImportParseError::InvalidRecordId { row: 2 });
    let err_json = serde_json::to_string(&err).unwrap();
    assert!(!err_json.contains("secret.invalid"));

    let bad_date_csv =
        b"work_email,status,completed_on\nalice@example.test,completed,SECRET_CELL_VALUE_123\n";
    let err = parse_screening_csv(bad_date_csv).unwrap_err();
    assert_eq!(err, ImportParseError::InvalidDate { row: 2 });
    let err_json = serde_json::to_string(&err).unwrap();
    assert!(!err_json.contains("SECRET_CELL_VALUE_123"));
}

#[test]
fn offline_replay_verifies_all_three_rules_rejects_tampering_and_fits_portable_limit() {
    let now = utc(2026, 3, 30);
    let inputs = RunInputs {
        roster: Some(roster(
            utc(2026, 3, 29),
            true,
            vec![
                person(
                    "emp-new",
                    "joiner@example.test",
                    Status::Active,
                    Some(date(2026, 3, 10)),
                ),
                person(
                    "emp-old",
                    "veteran@example.test",
                    Status::Active,
                    Some(date(2024, 1, 1)),
                ),
            ],
        )),
        screening_import: screening_complete(vec![ScreeningRecord {
            work_email: Some("joiner@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 12)),
        }]),
        training_import: ImportState::Complete {
            source_name: "KnowBe4 CSV".to_owned(),
            imported_at: utc(2026, 3, 29),
            records: parse_training_csv(
                b"work_email,content_name,status,completed_on\n\
                  joiner@example.test,Onboarding,completed,2026-03-15\n\
                  veteran@example.test,Annual,completed,2026-01-15\n",
            )
            .unwrap()
            .records,
        },
        api_training_snapshots: Vec::new(),
    };
    let bg = bg_settings(90, 5, &["clear"], &[], "work_email", 0);
    let hire = hire_settings(90, 30, &[], &[], 0);
    let annual = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg,
        training_on_hire: &hire,
        training_annual: &annual,
    };

    let evaluated = evaluate_run("ws-replay", &inputs, run_settings, now, now);
    assert_eq!(evaluated.background_check.outcome(), Outcome::Passed);
    assert_eq!(evaluated.training_on_hire.outcome(), Outcome::Passed);
    assert_eq!(evaluated.training_annual.outcome(), Outcome::Passed);

    // Receipt::replay reproduces every CheckResult bit-for-bit.
    let receipt = Receipt::from_evaluated("ws-replay", now, now, inputs, run_settings, &evaluated);
    let replayed = receipt.replay();
    assert_eq!(replayed.outcomes, evaluated.outcomes);
    for (replayed_check, evaluated_check) in [
        (&replayed.background_check, &evaluated.background_check),
        (&replayed.training_on_hire, &evaluated.training_on_hire),
        (&replayed.training_annual, &evaluated.training_annual),
    ] {
        let rep_bundle = portable::export("ws-replay", replayed_check).unwrap();
        let eval_bundle = portable::export("ws-replay", evaluated_check).unwrap();
        assert_eq!(rep_bundle.check_id, eval_bundle.check_id);
        assert_eq!(rep_bundle.record, eval_bundle.record);
        assert_eq!(
            serde_json::to_value(replayed_check).unwrap(),
            serde_json::to_value(evaluated_check).unwrap()
        );
    }

    // Portable Bundle::replay_judged succeeds on all 3 rules.
    for result in [
        &evaluated.background_check,
        &evaluated.training_on_hire,
        &evaluated.training_annual,
    ] {
        let bundle = portable::export("ws-replay", result).unwrap();
        let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
        assert_eq!(verified.outcome, Outcome::Passed);

        // Tampered outcome is rejected even when re-addressed.
        let mut tampered_outcome = portable::export("ws-replay", result).unwrap();
        tampered_outcome.record["outcome"] = Value::String("failed".to_owned());
        assert!(
            readdress(tampered_outcome)
                .replay_judged(RULES, &JUDGES)
                .is_err()
        );

        // Forged Complete + evaluated: false + InsufficientEvidence is rejected!
        let mut forged = portable::export("ws-replay", result).unwrap();
        forged.record["coverage"] = json!({ "state": "complete", "reasons": [] });
        forged.record["outcome"] = Value::String("insufficient_evidence".to_owned());
        forged.record["judged"] = match result.collection().rule.id {
            id if id == BACKGROUND_CHECK_BEFORE_START.id => {
                serde_json::to_value(BackgroundCheckJudgedInputs::default()).unwrap()
            }
            id if id == TRAINING_COMPLETED_ON_HIRE.id => {
                serde_json::to_value(TrainingOnHireJudgedInputs::default()).unwrap()
            }
            id if id == TRAINING_COMPLETED_ANNUALLY.id => {
                serde_json::to_value(TrainingAnnualJudgedInputs::default()).unwrap()
            }
            other => unreachable!("unexpected rule {other}"),
        };
        assert!(readdress(forged).replay_judged(RULES, &JUDGES).is_err());
    }

    // Mutating start_date_tolerance_days (from 5 to 1 when completed 2 days after start) is rejected.
    let mut mutated_tol = portable::export("ws-replay", &evaluated.background_check).unwrap();
    for setting in mutated_tol.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == START_DATE_TOLERANCE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 1 });
        }
    }
    assert!(
        readdress(mutated_tol)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Mutating accepted_outcomes (from ["clear"] to ["approved"]) is rejected.
    let mut mutated_acc = portable::export("ws-replay", &evaluated.background_check).unwrap();
    for setting in mutated_acc.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == ACCEPTED_OUTCOMES.key {
            setting["value"] = json!({ "kind": "names", "names": ["approved"] });
        }
    }
    assert!(
        readdress(mutated_acc)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Mutating training_due_days (from 30 to 2 when completed 5 days after start) is rejected.
    let mut mutated_due = portable::export("ws-replay", &evaluated.training_on_hire).unwrap();
    for setting in mutated_due.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == TRAINING_DUE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 2 });
        }
    }
    assert!(
        readdress(mutated_due)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Mutating recurrence_days (from 365 to 30 when completed 74 days ago) is rejected.
    let mut mutated_rec = portable::export("ws-replay", &evaluated.training_annual).unwrap();
    for setting in mutated_rec.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == RECURRENCE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 30 });
        }
    }
    assert!(
        readdress(mutated_rec)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Mutating max_unmatched_records (from 1 -> 0 when 1 joiner is unmatched) is rejected.
    let unmatched_fail = evaluate_background_check(
        "ws-replay",
        Some(&roster(
            utc(2026, 3, 29),
            true,
            vec![person(
                "emp-missing",
                "missing@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            )],
        )),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("someone-else@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-other".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &bg_settings(90, 5, &["clear"], &[], "work_email", 1),
        now,
        now,
    );
    assert_eq!(unmatched_fail.outcome(), Outcome::Failed);
    let mut mutated_unmatched = portable::export("ws-replay", &unmatched_fail).unwrap();
    for setting in mutated_unmatched.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == MAX_UNMATCHED_RECORDS.key {
            setting["value"] = json!({ "kind": "count", "count": 0 });
        }
    }
    assert!(
        readdress(mutated_unmatched)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // Overflow / inconsistent judged inputs are rejected.
    let mut overflow = portable::export("ws-replay", &evaluated.background_check).unwrap();
    let mut bad_map = BTreeMap::new();
    bad_map.insert(0u32, u32::MAX);
    let mut outer = BTreeMap::new();
    outer.insert("clear".to_owned(), bad_map);
    overflow.record["judged"] = serde_json::to_value(BackgroundCheckJudgedInputs {
        evaluated: true,
        in_scope: 1,
        exempt: 1,
        completed_by_outcome_and_days_late: outer,
        pending_days_past_start: BTreeMap::new(),
        unmatched_joiners: 0,
        undecided_joiners: 0,
        conflicts: 0,
    })
    .unwrap();
    assert!(readdress(overflow).replay_judged(RULES, &JUDGES).is_err());

    // Large roster (> 400 joiners) stays strictly within portable::MAX_BYTES (64 KiB) and replays.
    let large_people: Vec<Person> = (0..450)
        .map(|i| {
            person(
                &format!("emp-{i:04}"),
                &format!("joiner-{i:04}@example.test"),
                Status::Active,
                Some(date(2026, 3, 10)),
            )
        })
        .collect();
    let large_result = evaluate_background_check(
        "ws-large",
        Some(&roster(utc(2026, 3, 29), true, large_people)),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("joiner-0000@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-0000".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        }]),
        &bg_settings(90, 0, &["clear"], &[], "work_email", 500),
        now,
        now,
    );
    assert_eq!(large_result.outcome(), Outcome::Failed);
    assert!(portable::fits("ws-large", &large_result));
    let large_bundle = portable::export("ws-large", &large_result).unwrap();
    assert_eq!(
        large_bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        Outcome::Failed
    );
}

#[test]
fn parser_rejects_urls_across_every_field_and_enforces_csv_jsonb_size_cap() {
    let report_url = "https://token:secret@vendor.invalid/reports/ssn-123.pdf";

    // 1. valid_work_email rejects URLs, path/query/scheme delimiters, and invalid hostname labels.
    assert!(valid_work_email("alice+ops@sub-1.example.test"));
    assert!(valid_work_email("a@b.c"));
    for bad_email in [
        report_url,
        "token:secret@vendor.invalid",
        "alice@vendor.invalid/reports/1.pdf",
        "alice@vendor.invalid?token=secret",
        "alice@vendor.invalid#fragment",
        r"alice@vendor.invalid\share",
        "alice@-bad.test",
        "alice@bad-.test",
        "alice@localhost",
        "alice@example.test\n",
    ] {
        assert!(
            !valid_work_email(bad_email),
            "expected valid_work_email to reject {bad_email:?}"
        );
    }

    // 2. URL in work_email is rejected across screening & training CSV and record parsers without
    //    echoing the URL.
    let scr_email_csv = format!("work_email,status\n{report_url},completed\n");
    let err = parse_screening_csv(scr_email_csv.as_bytes()).unwrap_err();
    assert_eq!(err, ImportParseError::InvalidEmail { row: 2 });
    assert!(
        !serde_json::to_string(&err)
            .unwrap()
            .contains("vendor.invalid")
    );

    let trn_email_csv = format!("work_email,status\n{report_url},completed\n");
    let err = parse_training_csv(trn_email_csv.as_bytes()).unwrap_err();
    assert_eq!(err, ImportParseError::InvalidEmail { row: 2 });
    assert!(
        !serde_json::to_string(&err)
            .unwrap()
            .contains("vendor.invalid")
    );

    let err = parse_screening_records(&[RawScreeningRecord {
        work_email: Some(report_url.to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: None,
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some("2026-03-01".to_owned()),
    }])
    .unwrap_err();
    assert_eq!(err, ImportParseError::InvalidEmail { row: 1 });

    let err = parse_training_records(&[RawTrainingRecord {
        work_email: report_url.to_owned(),
        record_id: None,
        content_name: Some("Onboarding".to_owned()),
        status: "completed".to_owned(),
        completed_on: Some("2026-03-01".to_owned()),
    }])
    .unwrap_err();
    assert_eq!(err, ImportParseError::InvalidEmail { row: 1 });

    // 3. URL in person_id, candidate_id, and content_name is rejected with InvalidRow (no echo),
    //    while URL in record_id continues returning InvalidRecordId.
    for url in [
        report_url,
        "//vendor.invalid/reports/ssn-123.pdf",
        "mailto:alice@vendor.invalid",
        "ftp://vendor.invalid/export.csv",
    ] {
        let scr_person_csv = format!("person_id,status\n{url},completed\n");
        let err = parse_screening_csv(scr_person_csv.as_bytes()).unwrap_err();
        assert_eq!(err, ImportParseError::InvalidRow { row: 2 });
        assert!(
            !serde_json::to_string(&err)
                .unwrap()
                .contains("vendor.invalid")
        );

        let scr_cand_csv = format!("candidate_id,status\n{url},completed\n");
        let err = parse_screening_csv(scr_cand_csv.as_bytes()).unwrap_err();
        assert_eq!(err, ImportParseError::InvalidRow { row: 2 });
        assert!(
            !serde_json::to_string(&err)
                .unwrap()
                .contains("vendor.invalid")
        );

        let trn_content_csv =
            format!("work_email,content_name,status\nalice@example.test,{url},completed\n");
        let err = parse_training_csv(trn_content_csv.as_bytes()).unwrap_err();
        assert_eq!(err, ImportParseError::InvalidRow { row: 2 });
        assert!(
            !serde_json::to_string(&err)
                .unwrap()
                .contains("vendor.invalid")
        );
    }

    let rec_url_csv =
        format!("work_email,record_id,status\nalice@example.test,{report_url},completed\n");
    assert_eq!(
        parse_screening_csv(rec_url_csv.as_bytes()).unwrap_err(),
        ImportParseError::InvalidRecordId { row: 2 }
    );

    // 4. Compact CSVs under 3 MiB raw whose sanitized canonical JSONB exceeds 3 MiB are rejected.
    let mut screening_amplified = String::with_capacity(240_000);
    screening_amplified.push_str("person_id,status\n");
    for _ in 0..56_000 {
        screening_amplified.push_str("a,p\n");
    }
    assert!(screening_amplified.len() < limits::BODY_LIMIT_3M);
    assert_eq!(
        parse_screening_csv(screening_amplified.as_bytes()).unwrap_err(),
        ImportParseError::PayloadTooLarge
    );

    let mut training_amplified = String::with_capacity(1_000_000);
    training_amplified.push_str("work_email,status\n");
    for _ in 0..74_000 {
        training_amplified.push_str("a@b.c,passed\n");
    }
    assert!(training_amplified.len() < limits::BODY_LIMIT_3M);
    assert_eq!(
        parse_training_csv(training_amplified.as_bytes()).unwrap_err(),
        ImportParseError::PayloadTooLarge
    );
}

#[test]
fn multi_hr_person_id_match_resolves_namespaced_ids_and_reports_exact_colliding_key() {
    let now = utc(2026, 3, 20);
    let mut bamboo_alice = person(
        "bamboohr:1",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    bamboo_alice.sources = vec![PersonSource {
        provider: Provider::Bamboohr,
        person_id: "1".to_owned(),
        status: Status::Active,
        source_status: "Active".to_owned(),
        start_date: Some(date(2026, 3, 10)),
        end_date: None,
    }];

    let mut deel_bob = person(
        "deel:1",
        "bob@example.test",
        Status::Active,
        Some(date(2026, 3, 12)),
    );
    deel_bob.sources = vec![PersonSource {
        provider: Provider::Deel,
        person_id: "1".to_owned(),
        status: Status::Active,
        source_status: "active".to_owned(),
        start_date: Some(date(2026, 3, 12)),
        end_date: None,
    }];

    let composed_roster = RecordedRoster {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: utc(2026, 3, 19),
            complete: true,
            people: vec![bamboo_alice, deel_bob],
            sources: Vec::new(),
            conflicts: Vec::new(),
        },
    };
    let settings = bg_settings(90, 5, &["clear"], &[], "person_id", 0);

    // 1. Namespaced person IDs (`bamboohr:1`, `deel:1`) match cleanly -> Passed!
    let namespaced_csv = parse_screening_csv(
        b"person_id,record_id,status,outcome_category,completed_on\n\
          bamboohr:1,chk-bhr,completed,clear,2026-03-09\n\
          deel:1,chk-deel,completed,clear,2026-03-11\n",
    )
    .unwrap();
    let passed = evaluate_background_check(
        "ws-multi-hr",
        Some(&composed_roster),
        &screening_complete(namespaced_csv.records),
        &settings,
        now,
        now,
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    let verified = portable::export("ws-multi-hr", &passed)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(verified.outcome, Outcome::Passed);

    // 2. Ambiguous raw person_id ("1") -> InsufficientEvidence naming "'1'", NOT "'bamboohr:1'"!
    let raw_ambiguous_csv = parse_screening_csv(
        b"person_id,record_id,status,outcome_category,completed_on\n\
          1,chk-raw,completed,clear,2026-03-09\n",
    )
    .unwrap();
    let ambiguous = evaluate_background_check(
        "ws-multi-hr",
        Some(&composed_roster),
        &screening_complete(raw_ambiguous_csv.records),
        &settings,
        now,
        now,
    );
    assert_eq!(ambiguous.outcome(), Outcome::InsufficientEvidence);
    let ambiguous_obs: Vec<_> = ambiguous
        .observations()
        .iter()
        .filter(|obs| obs.label == "Joiner match ambiguous")
        .collect();
    assert_eq!(ambiguous_obs.len(), 2);
    for obs in ambiguous_obs {
        assert!(
            obs.detail.contains("shares match key '1'"),
            "expected actual colliding key '1' in detail: {}",
            obs.detail
        );
        assert!(
            !obs.detail.contains("shares match key 'bamboohr:1'")
                && !obs.detail.contains("shares match key 'deel:1'"),
            "must not misreport non-colliding primary key: {}",
            obs.detail
        );
    }
}

#[test]
fn offline_replay_rejects_forged_exempt_unevaluated_complete_and_out_of_bounds_inputs() {
    let now = utc(2026, 3, 30);
    let inputs = RunInputs {
        roster: Some(roster(
            utc(2026, 3, 29),
            true,
            vec![
                person(
                    "emp-new",
                    "joiner@example.test",
                    Status::Active,
                    Some(date(2026, 3, 10)),
                ),
                person(
                    "emp-old",
                    "veteran@example.test",
                    Status::Active,
                    Some(date(2024, 1, 1)),
                ),
            ],
        )),
        screening_import: screening_complete(vec![ScreeningRecord {
            work_email: Some("joiner@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 12)),
        }]),
        training_import: ImportState::Complete {
            source_name: "KnowBe4 CSV".to_owned(),
            imported_at: utc(2026, 3, 29),
            records: parse_training_csv(
                b"work_email,content_name,status,completed_on\n\
                  joiner@example.test,Onboarding,completed,2026-03-15\n\
                  veteran@example.test,Annual,completed,2026-01-15\n",
            )
            .unwrap()
            .records,
        },
        api_training_snapshots: Vec::new(),
    };
    let bg = bg_settings(90, 5, &["clear"], &[], "work_email", 0);
    let hire = hire_settings(90, 30, &[], &[], 0);
    let annual = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg,
        training_on_hire: &hire,
        training_annual: &annual,
    };
    let evaluated = evaluate_run("ws-forge", &inputs, run_settings, now, now);

    // 1. All 3 rules reject forged exempt > 0 when exempt_roles_or_countries is State::None or
    //    State::Unset, and reject forged !evaluated + CoverageState::Complete + NotApplicable.
    for (result, forged_exempt, forged_uneval) in [
        (
            &evaluated.background_check,
            serde_json::to_value(BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                exempt: 1,
                ..BackgroundCheckJudgedInputs::default()
            })
            .unwrap(),
            serde_json::to_value(BackgroundCheckJudgedInputs::default()).unwrap(),
        ),
        (
            &evaluated.training_on_hire,
            serde_json::to_value(TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                exempt: 1,
                ..TrainingOnHireJudgedInputs::default()
            })
            .unwrap(),
            serde_json::to_value(TrainingOnHireJudgedInputs::default()).unwrap(),
        ),
        (
            &evaluated.training_annual,
            serde_json::to_value(TrainingAnnualJudgedInputs {
                evaluated: true,
                in_scope: 1,
                exempt: 1,
                ..TrainingAnnualJudgedInputs::default()
            })
            .unwrap(),
            serde_json::to_value(TrainingAnnualJudgedInputs::default()).unwrap(),
        ),
    ] {
        // Forged exempt > 0 with State::None
        let mut exempt_none = portable::export("ws-forge", result).unwrap();
        exempt_none.record["outcome"] = Value::String("not_applicable".to_owned());
        exempt_none.record["judged"] = forged_exempt.clone();
        assert!(
            readdress(exempt_none)
                .replay_judged(RULES, &JUDGES)
                .is_err(),
            "rule {} must reject exempt > 0 with State::None",
            result.collection().rule.id
        );

        // Forged exempt > 0 with State::Unset
        let mut exempt_unset = portable::export("ws-forge", result).unwrap();
        for setting in exempt_unset.record["settings"].as_array_mut().unwrap() {
            if setting["key"] == EXEMPT_ROLES_OR_COUNTRIES.key {
                let map = setting.as_object_mut().unwrap();
                map.insert("state".to_owned(), Value::String("unset".to_owned()));
                map.remove("value");
            }
        }
        exempt_unset.record["outcome"] = Value::String("not_applicable".to_owned());
        exempt_unset.record["judged"] = forged_exempt;
        assert!(
            readdress(exempt_unset)
                .replay_judged(RULES, &JUDGES)
                .is_err(),
            "rule {} must reject exempt > 0 with State::Unset",
            result.collection().rule.id
        );

        // Forged !evaluated + CoverageState::Complete + NotApplicable
        let mut uneval_complete = portable::export("ws-forge", result).unwrap();
        uneval_complete.record["coverage"] = json!({ "state": "complete", "reasons": [] });
        uneval_complete.record["outcome"] = Value::String("not_applicable".to_owned());
        uneval_complete.record["judged"] = forged_uneval;
        assert!(
            readdress(uneval_complete)
                .replay_judged(RULES, &JUDGES)
                .is_err(),
            "rule {} must reject !evaluated with CoverageState::Complete",
            result.collection().rule.id
        );
    }

    // 2. Rule 1 rejects negative and > lookback_days pending keys, plus empty / uppercase outcomes.
    for (bad_judged, outcome) in [
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                pending_days_past_start: BTreeMap::from([(-1, 1)]),
                ..BackgroundCheckJudgedInputs::default()
            },
            "insufficient_evidence",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                pending_days_past_start: BTreeMap::from([(91, 1)]),
                ..BackgroundCheckJudgedInputs::default()
            },
            "failed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_by_outcome_and_days_late: BTreeMap::from([(
                    String::new(),
                    BTreeMap::from([(0, 1)]),
                )]),
                ..BackgroundCheckJudgedInputs::default()
            },
            "failed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_by_outcome_and_days_late: BTreeMap::from([(
                    "CLEAR".to_owned(),
                    BTreeMap::from([(0, 1)]),
                )]),
                ..BackgroundCheckJudgedInputs::default()
            },
            "failed",
        ),
    ] {
        let mut forged = portable::export("ws-forge", &evaluated.background_check).unwrap();
        forged.record["outcome"] = Value::String(outcome.to_owned());
        forged.record["judged"] = serde_json::to_value(bad_judged).unwrap();
        assert!(readdress(forged).replay_judged(RULES, &JUDGES).is_err());
    }

    // 3. Rule 2 rejects negative and > lookback_days keys in both incomplete and no_record maps.
    for (bad_judged, outcome) in [
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                incomplete_days_since_start: BTreeMap::from([(-1, 1)]),
                ..TrainingOnHireJudgedInputs::default()
            },
            "passed",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                incomplete_days_since_start: BTreeMap::from([(91, 1)]),
                ..TrainingOnHireJudgedInputs::default()
            },
            "failed",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_days_since_start: BTreeMap::from([(-1, 1)]),
                ..TrainingOnHireJudgedInputs::default()
            },
            "passed",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_days_since_start: BTreeMap::from([(91, 1)]),
                ..TrainingOnHireJudgedInputs::default()
            },
            "failed",
        ),
    ] {
        let mut forged = portable::export("ws-forge", &evaluated.training_on_hire).unwrap();
        forged.record["outcome"] = Value::String(outcome.to_owned());
        forged.record["judged"] = serde_json::to_value(bad_judged).unwrap();
        assert!(readdress(forged).replay_judged(RULES, &JUDGES).is_err());
    }

    // 4. Legitimate unevaluated checks (Partial coverage, evaluated: false) still replay cleanly.
    let legit_uneval = evaluate_background_check(
        "ws-forge",
        inputs.roster.as_ref(),
        &ImportState::Missing,
        &bg,
        now,
        now,
    );
    assert_eq!(legit_uneval.outcome(), Outcome::InsufficientEvidence);
    let verified = portable::export("ws-forge", &legit_uneval)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
}

#[test]
fn conflicting_hr_email_is_not_misreported_as_unmatched_import() {
    let now = utc(2026, 3, 30);
    let roster_with_conflict = RecordedRoster {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: utc(2026, 3, 29),
            complete: true,
            people: vec![person(
                "emp-ok",
                "ok@example.test",
                Status::Active,
                Some(date(2024, 1, 1)),
            )],
            sources: Vec::new(),
            conflicts: vec![PersonConflict {
                work_email: "conflict@example.test".to_owned(),
                kind: ConflictKind::ConflictingStartDate,
                records: vec![
                    PersonSource {
                        provider: Provider::Bamboohr,
                        person_id: "b-1".to_owned(),
                        status: Status::Active,
                        source_status: "Active".to_owned(),
                        start_date: Some(date(2026, 3, 1)),
                        end_date: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                    },
                ],
            }],
        },
    };

    let screening_import = screening_complete(vec![ScreeningRecord {
        work_email: Some("conflict@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-conflict".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 2, 25)),
    }]);
    let training_import = ImportState::Complete {
        source_name: "KnowBe4 CSV".to_owned(),
        imported_at: utc(2026, 3, 29),
        records: parse_training_csv(
            b"work_email,record_id,content_name,status,completed_on\n\
              ok@example.test,enr-ok,Annual,completed,2026-01-10\n\
              conflict@example.test,enr-conflict,Annual,completed,2026-03-10\n",
        )
        .unwrap()
        .records,
    };

    let bg = evaluate_background_check(
        "ws-conflict",
        Some(&roster_with_conflict),
        &screening_import,
        &bg_settings(90, 5, &["clear"], &[], "work_email", 0),
        now,
        now,
    );
    let hire = evaluate_training_on_hire(
        "ws-conflict",
        Some(&roster_with_conflict),
        &training_import,
        &hire_settings(90, 30, &[], &[], 0),
        now,
        now,
    );
    let annual = evaluate_training_annual(
        "ws-conflict",
        Some(&roster_with_conflict),
        &training_import,
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );

    for check in [&bg, &hire, &annual] {
        assert_eq!(check.outcome(), Outcome::InsufficientEvidence);
        assert!(
            check
                .observations()
                .iter()
                .any(|o| o.key == "hr-roster-conflict-0")
        );
        assert!(
            !check.observations().iter().any(|o| {
                (o.key.starts_with("unmatched-screening-")
                    || o.key.starts_with("unmatched-training-"))
                    && o.detail.contains("conflict@example.test")
            }),
            "rule {} must not misreport conflicting HR email as unmatched import",
            check.collection().rule.id
        );
    }
}
