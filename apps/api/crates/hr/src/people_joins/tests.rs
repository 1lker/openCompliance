use chrono::{DateTime, Days, NaiveDate, TimeZone, Utc};
use open_compliance_core::canonical_json::hex_lower;
use serde_json::{Value, json};

use super::{
    parser::{
        INVALID_HRIS_SCREENING_SENTINEL, ImportParseError, RawScreeningRecord, RawTrainingRecord,
        ScreeningRecord, ScreeningStatus, TrainingImportRecord, parse_screening_csv,
        parse_screening_records, parse_training_csv, parse_training_records, sha256_hex,
        valid_work_email,
    },
    rules::{
        ACCEPTED_OUTCOMES, ApiTrainingSnapshot, BACKGROUND_CHECK_BEFORE_START,
        BACKGROUND_CHECK_PARAMS, BackgroundCheckJudgedInputs, EXEMPT_ROLES_OR_COUNTRIES,
        ImportState, JUDGES, LOOKBACK_DAYS, MATCH_KEY, MAX_UNMATCHED_RECORDS, PARAMETERS,
        RECURRENCE_DAYS, RULES, Receipt, RecordedRoster, RunInputs, RunSettings,
        SELECTED_TRAINING_CONTENT, START_DATE_TOLERANCE_DAYS, TRAINING_ANNUAL_PARAMS,
        TRAINING_COMPLETED_ANNUALLY, TRAINING_COMPLETED_ON_HIRE, TRAINING_DUE_DAYS,
        TRAINING_ON_HIRE_PARAMS, TrainingAnnualJudgedInputs, TrainingOnHireJudgedInputs,
        evaluate_background_check, evaluate_run, evaluate_training_annual,
        evaluate_training_on_hire,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome, Provider,
        portable::{self, Bundle},
    },
    hr_roster::{
        self, ConflictKind, Latest, Person, PersonConflict, PersonScreening, PersonSource,
        Recorded, Roster, Status,
    },
    limits,
    test_settings::{Settings, State as SettingState, Value as SettingValue},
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
    bundle.check_id = format!("{prefix}-{}", hex_lower(digest));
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
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: None,
                        screening: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: None,
                        screening: None,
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
    overflow.record["judged"] = serde_json::to_value(BackgroundCheckJudgedInputs {
        evaluated: true,
        in_scope: 1,
        exempt: 1,
        completed_accepted_count: u32::MAX,
        max_completed_accepted_days_late: Some(0),
        accepted_outcomes_sha256: Some(sha256_hex(br#"["clear"]"#)),
        ..BackgroundCheckJudgedInputs::default()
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
    let mut screening_amplified = String::with_capacity(370_000);
    screening_amplified.push_str("person_id,candidate_id,record_id,status,outcome_category\n");
    for _ in 0..36_000 {
        screening_amplified.push_str("a,b,c,p,d\n");
    }
    assert!(screening_amplified.len() < limits::BODY_LIMIT_3M);
    assert_eq!(
        parse_screening_csv(screening_amplified.as_bytes()).unwrap_err(),
        ImportParseError::PayloadTooLarge
    );

    let mut training_amplified = String::with_capacity(910_000);
    training_amplified.push_str("work_email,record_id,content_name,status,completed_on\n");
    for _ in 0..32_000 {
        training_amplified.push_str("a@b.c,r,c,passed,2026-01-01\n");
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
        department: None,
        title: None,
        country: None,
        candidate_id: None,
        screening: None,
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
        department: None,
        title: None,
        country: None,
        candidate_id: None,
        screening: None,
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

    // 2. Rule 1 rejects > lookback_days bounds and inconsistent count/option/digest fields.
    let clear_digest = sha256_hex(br#"["clear"]"#);
    for (bad_judged, outcome) in [
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                pending_count: 1,
                max_pending_days_past_start: Some(91),
                ..BackgroundCheckJudgedInputs::default()
            },
            "failed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_accepted_count: 1,
                max_completed_accepted_days_late: Some(91),
                accepted_outcomes_sha256: Some(clear_digest.clone()),
                ..BackgroundCheckJudgedInputs::default()
            },
            "failed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_accepted_count: 1,
                max_completed_accepted_days_late: None,
                accepted_outcomes_sha256: Some(clear_digest.clone()),
                ..BackgroundCheckJudgedInputs::default()
            },
            "passed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_accepted_count: 1,
                max_completed_accepted_days_late: Some(0),
                accepted_outcomes_sha256: None,
                ..BackgroundCheckJudgedInputs::default()
            },
            "passed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_accepted_count: 1,
                max_completed_accepted_days_late: Some(0),
                accepted_outcomes_sha256: Some("0000".to_owned()),
                ..BackgroundCheckJudgedInputs::default()
            },
            "passed",
        ),
        (
            BackgroundCheckJudgedInputs {
                evaluated: true,
                in_scope: 2,
                completed_accepted_count: 1,
                max_completed_accepted_days_late: Some(0),
                accepted_outcomes_sha256: Some(clear_digest),
                completed_unclassified_count: 1,
                max_completed_unclassified_days_late: Some(0),
                ..BackgroundCheckJudgedInputs::default()
            },
            "passed",
        ),
    ] {
        let mut forged = portable::export("ws-forge", &evaluated.background_check).unwrap();
        forged.record["outcome"] = Value::String(outcome.to_owned());
        forged.record["judged"] = serde_json::to_value(bad_judged).unwrap();
        assert!(readdress(forged).replay_judged(RULES, &JUDGES).is_err());
    }

    // 3. Rule 2 rejects > lookback_days bounds and inconsistent partition/min-max/option fields.
    for (bad_judged, outcome) in [
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                incomplete_count: 1,
                max_incomplete_days_since_start: Some(91),
                ..TrainingOnHireJudgedInputs::default()
            },
            "failed",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_past_due_count: 1,
                min_no_record_past_due_days: Some(91),
                max_no_record_past_due_days: Some(91),
                ..TrainingOnHireJudgedInputs::default()
            },
            "insufficient_evidence",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_past_due_count: 1,
                min_no_record_past_due_days: Some(40),
                max_no_record_past_due_days: Some(50),
                ..TrainingOnHireJudgedInputs::default()
            },
            "insufficient_evidence",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 2,
                no_record_past_due_count: 2,
                min_no_record_past_due_days: Some(50),
                max_no_record_past_due_days: Some(40),
                ..TrainingOnHireJudgedInputs::default()
            },
            "insufficient_evidence",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_not_due_count: 1,
                max_no_record_not_due_days: Some(31),
                ..TrainingOnHireJudgedInputs::default()
            },
            "passed",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                no_record_past_due_count: 1,
                min_no_record_past_due_days: Some(30),
                max_no_record_past_due_days: Some(30),
                ..TrainingOnHireJudgedInputs::default()
            },
            "insufficient_evidence",
        ),
        (
            TrainingOnHireJudgedInputs {
                evaluated: true,
                in_scope: 1,
                completed_only_dated_count: 1,
                max_completed_only_dated_days_after: Some(91),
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
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: None,
                        screening: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: None,
                        screening: None,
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

fn training_complete(records: Vec<TrainingImportRecord>) -> ImportState<TrainingImportRecord> {
    ImportState::Complete {
        source_name: "KnowBe4 CSV".to_owned(),
        imported_at: utc(2026, 3, 29),
        records,
    }
}

fn unset_setting(settings: Settings, key: &str) -> Settings {
    let mut all = settings.into_vec();
    if let Some(setting) = all.iter_mut().find(|setting| setting.key == key) {
        setting.state = SettingState::Unset;
    }
    Settings::new(all)
}

fn assert_replays(workspace_id: &str, result: &CheckResult) -> Bundle {
    assert!(
        portable::fits(workspace_id, result),
        "rule {} must fit portable::MAX_BYTES",
        result.collection().rule.id
    );
    let bundle = portable::export(workspace_id, result).unwrap();
    let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, result.outcome());
    bundle
}

fn compose_two(
    bamboo_as_of: DateTime<Utc>,
    bamboo_people: Vec<Person>,
    deel_as_of: DateTime<Utc>,
    deel_people: Vec<Person>,
) -> RecordedRoster {
    let composed = hr_roster::compose(vec![
        (
            Provider::Bamboohr,
            true,
            Roster {
                as_of: bamboo_as_of,
                complete: true,
                people: bamboo_people,
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
        (
            Provider::Deel,
            true,
            Roster {
                as_of: deel_as_of,
                complete: true,
                people: deel_people,
                sources: Vec::new(),
                conflicts: Vec::new(),
            },
        ),
    ]);
    match composed {
        Latest::One(recorded) => RecordedRoster::from(recorded),
        other => panic!("expected Latest::One from compose, got {other:?}"),
    }
}

#[test]
fn missing_start_date_fails_closed_for_active_and_unexcluded_leavers_in_rules_1_and_2() {
    let now = utc(2026, 3, 30);
    // cutoff for lookback = 90 is 2025-12-30.
    let cutoff = date(2026, 3, 30).checked_sub_days(Days::new(90)).unwrap();
    let before_cutoff = cutoff.checked_sub_days(Days::new(1)).unwrap();

    let bg = bg_settings(90, 5, &["clear"], &[], "work_email", 0);
    let hire = hire_settings(90, 30, &[], &[], 0);
    let scr = screening_complete(vec![ScreeningRecord {
        work_email: Some("someone@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-1".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 1)),
    }]);
    let trn = training_complete(vec![TrainingImportRecord {
        work_email: "someone@example.test".to_owned(),
        record_id: Some("enr-1".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2026, 3, 5)),
    }]);

    // 1. Active person missing start_date -> InsufficientEvidence in Rules 1 & 2 (never skipped).
    let active_no_start = person("emp-a", "active@example.test", Status::Active, None);
    let r_active = roster(utc(2026, 3, 29), true, vec![active_no_start]);
    let bg_active = evaluate_background_check("ws-412-6", Some(&r_active), &scr, &bg, now, now);
    let hire_active = evaluate_training_on_hire("ws-412-6", Some(&r_active), &trn, &hire, now, now);
    for res in [&bg_active, &hire_active] {
        assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
        assert!(
            res.observations()
                .iter()
                .any(|o| o.label == "Joiner missing start date")
        );
        assert_replays("ws-412-6", res);
    }

    // 2. Leaver missing start_date with no end_date, or end_date >= cutoff -> InsufficientEvidence.
    let leaver_no_end = person("emp-l1", "l1@example.test", Status::Leaver, None);
    let mut leaver_on_cutoff = person("emp-l2", "l2@example.test", Status::Leaver, None);
    leaver_on_cutoff.end_date = Some(cutoff);
    for leaver in [leaver_no_end, leaver_on_cutoff] {
        let r = roster(utc(2026, 3, 29), true, vec![leaver]);
        let bg_res = evaluate_background_check("ws-412-6", Some(&r), &scr, &bg, now, now);
        let hire_res = evaluate_training_on_hire("ws-412-6", Some(&r), &trn, &hire, now, now);
        assert_eq!(bg_res.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(hire_res.outcome(), Outcome::InsufficientEvidence);
        assert_replays("ws-412-6", &bg_res);
        assert_replays("ws-412-6", &hire_res);
    }

    // 3. Leaver missing start_date proven left strictly before cutoff (end_date < cutoff) and
    //    NotStarted missing start_date -> excluded (NotApplicable when alone).
    let mut old_leaver = person("emp-old", "old@example.test", Status::Leaver, None);
    old_leaver.end_date = Some(before_cutoff);
    let not_started = person("emp-ns", "ns@example.test", Status::NotStarted, None);
    let r_excluded = roster(utc(2026, 3, 29), true, vec![old_leaver, not_started]);
    let bg_excl = evaluate_background_check("ws-412-6", Some(&r_excluded), &scr, &bg, now, now);
    let hire_excl = evaluate_training_on_hire("ws-412-6", Some(&r_excluded), &trn, &hire, now, now);
    assert_eq!(bg_excl.outcome(), Outcome::NotApplicable);
    assert_eq!(hire_excl.outcome(), Outcome::NotApplicable);
    assert_replays("ws-412-6", &bg_excl);
    assert_replays("ws-412-6", &hire_excl);
}

#[test]
fn future_completion_date_fails_closed_across_all_three_rules() {
    let now = utc(2026, 3, 20);
    let future = date(2026, 3, 21);
    let joiner = person(
        "emp-1",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    let tenured = person(
        "emp-2",
        "veteran@example.test",
        Status::Active,
        Some(date(2024, 1, 1)),
    );
    let r = roster(utc(2026, 3, 19), true, vec![joiner, tenured]);

    // Rule 1: completed_on = today + 1 -> InsufficientEvidence (even with accepted outcome).
    let bg = evaluate_background_check(
        "ws-412-7",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-future".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(future),
        }]),
        &bg_settings(90, 30, &["clear"], &[], "work_email", 0),
        now,
        now,
    );
    assert_eq!(bg.outcome(), Outcome::InsufficientEvidence);
    assert!(
        bg.observations()
            .iter()
            .any(|o| o.label == "Joiner screening has future completion date")
    );
    assert_replays("ws-412-7", &bg);

    // Rule 2: completed_on = today + 1 -> InsufficientEvidence (even within 30-day due window).
    let hire = evaluate_training_on_hire(
        "ws-412-7",
        Some(&r),
        &training_complete(vec![TrainingImportRecord {
            work_email: "alice@example.test".to_owned(),
            record_id: Some("enr-future".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(future),
        }]),
        &hire_settings(90, 30, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(hire.outcome(), Outcome::InsufficientEvidence);
    assert!(
        hire.observations()
            .iter()
            .any(|o| o.label == "Joiner training has future completion date")
    );
    assert_replays("ws-412-7", &hire);

    // Rule 3: expired 2024 row + future row -> InsufficientEvidence (future never wins .max()).
    let annual = evaluate_training_annual(
        "ws-412-7",
        Some(&r),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "veteran@example.test".to_owned(),
                record_id: Some("enr-old".to_owned()),
                content_name: Some("Annual".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2024, 6, 1)),
            },
            TrainingImportRecord {
                work_email: "veteran@example.test".to_owned(),
                record_id: Some("enr-future".to_owned()),
                content_name: Some("Annual".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(future),
            },
        ]),
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(annual.outcome(), Outcome::InsufficientEvidence);
    assert!(
        annual
            .observations()
            .iter()
            .any(|o| o.label == "Active person training has future completion date")
    );
    assert_replays("ws-412-7", &annual);
}

#[test]
fn multi_hr_field_disagreements_fail_closed_regardless_of_sync_order() {
    let now = utc(2026, 3, 30);
    let earlier = utc(2026, 3, 28);
    let later = utc(2026, 3, 29);

    for (bamboo_as_of, deel_as_of) in [(later, earlier), (earlier, later)] {
        // 1. Exemption country conflict (US vs DE) with country:DE exempt -> all 3 rules
        //    fail closed naming 'country' and 'BambooHR and Deel' regardless of sync order.
        let mut b_joiner = person(
            "b-1",
            "alice@example.test",
            Status::Active,
            Some(date(2026, 2, 1)),
        );
        b_joiner.country = Some("US".to_owned());
        let mut d_joiner = b_joiner.clone();
        d_joiner.id = "d-1".to_owned();
        d_joiner.country = Some("DE".to_owned());

        let mut b_tenured = person(
            "b-2",
            "vet@example.test",
            Status::Active,
            Some(date(2024, 1, 1)),
        );
        b_tenured.country = Some("US".to_owned());
        let mut d_tenured = b_tenured.clone();
        d_tenured.id = "d-2".to_owned();
        d_tenured.country = Some("DE".to_owned());

        let country_conflict_roster = compose_two(
            bamboo_as_of,
            vec![b_joiner, b_tenured],
            deel_as_of,
            vec![d_joiner, d_tenured],
        );

        let bg_country = evaluate_background_check(
            "ws-412-12",
            Some(&country_conflict_roster),
            &screening_complete(vec![ScreeningRecord {
                work_email: Some("other@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("chk-1".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 1, 15)),
            }]),
            &bg_settings(90, 5, &["clear"], &["country:DE"], "work_email", 1),
            now,
            now,
        );
        let hire_country = evaluate_training_on_hire(
            "ws-412-12",
            Some(&country_conflict_roster),
            &training_complete(vec![TrainingImportRecord {
                work_email: "other@example.test".to_owned(),
                record_id: Some("enr-1".to_owned()),
                content_name: Some("Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 2, 10)),
            }]),
            &hire_settings(90, 30, &[], &["country:DE"], 1),
            now,
            now,
        );
        let annual_country = evaluate_training_annual(
            "ws-412-12",
            Some(&country_conflict_roster),
            &training_complete(vec![TrainingImportRecord {
                work_email: "other@example.test".to_owned(),
                record_id: Some("enr-2".to_owned()),
                content_name: Some("Annual".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 1, 10)),
            }]),
            &[],
            &annual_settings(365, &[], &["country:DE"], 1),
            now,
            now,
        );
        for res in [&bg_country, &hire_country, &annual_country] {
            assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
            assert!(
                res.observations().iter().any(|o| {
                    o.detail.contains("'country'") && o.detail.contains("BambooHR and Deel")
                }),
                "rule {} missing country conflict detail: {:?}",
                res.collection().rule.id,
                res.observations()
            );
            assert_replays("ws-412-12", res);
        }

        // 2. Title conflict with role:Contractor (reads title+department) -> fails closed,
        //    whereas with country:DE (only reads country) or empty exemptions -> Passes!
        let mut b_role = person(
            "b-role",
            "role@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        );
        b_role.title = Some("Engineer".to_owned());
        let mut d_role = b_role.clone();
        d_role.id = "d-role".to_owned();
        d_role.title = Some("Contractor".to_owned());
        let role_roster = compose_two(bamboo_as_of, vec![b_role], deel_as_of, vec![d_role]);
        let role_scr = screening_complete(vec![ScreeningRecord {
            work_email: Some("role@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-role".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        }]);
        let role_conflict = evaluate_background_check(
            "ws-412-12",
            Some(&role_roster),
            &role_scr,
            &bg_settings(90, 5, &["clear"], &["role:Contractor"], "work_email", 0),
            now,
            now,
        );
        assert_eq!(role_conflict.outcome(), Outcome::InsufficientEvidence);
        assert!(
            role_conflict
                .observations()
                .iter()
                .any(|o| o.detail.contains("'title'") && o.detail.contains("BambooHR and Deel"))
        );

        let unread_role_pass = evaluate_background_check(
            "ws-412-12",
            Some(&role_roster),
            &role_scr,
            &bg_settings(90, 5, &["clear"], &["country:DE"], "work_email", 0),
            now,
            now,
        );
        assert_eq!(unread_role_pass.outcome(), Outcome::Passed);

        // 3. CandidateId conflict fails closed when match_key == candidate_id, passes on work_email.
        let mut b_cand = person(
            "b-c",
            "cand@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        );
        b_cand.candidate_id = Some("cand-A".to_owned());
        let mut d_cand = b_cand.clone();
        d_cand.id = "d-c".to_owned();
        d_cand.candidate_id = Some("cand-B".to_owned());
        let cand_roster = compose_two(bamboo_as_of, vec![b_cand], deel_as_of, vec![d_cand]);
        let cand_scr = screening_complete(vec![ScreeningRecord {
            work_email: Some("cand@example.test".to_owned()),
            candidate_id: Some("cand-A".to_owned()),
            person_id: None,
            record_id: Some("chk-cand".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        }]);
        let cand_conflict = evaluate_background_check(
            "ws-412-12",
            Some(&cand_roster),
            &cand_scr,
            &bg_settings(90, 5, &["clear"], &[], "candidate_id", 0),
            now,
            now,
        );
        assert_eq!(cand_conflict.outcome(), Outcome::InsufficientEvidence);
        assert!(cand_conflict.observations().iter().any(|o| {
            o.detail.contains("'candidate_id'") && o.detail.contains("BambooHR and Deel")
        }));
        assert!(
            !cand_conflict
                .observations()
                .iter()
                .any(|o| o.key.starts_with("unmatched-screening-"))
        );
        let cand_summary = cand_conflict
            .observations()
            .iter()
            .find(|o| o.key == "summary")
            .unwrap();
        assert!(
            cand_summary
                .detail
                .contains("0 unmatched screening record(s)")
        );
        assert_replays("ws-412-12", &cand_conflict);

        let email_match_ok = evaluate_background_check(
            "ws-412-12",
            Some(&cand_roster),
            &cand_scr,
            &bg_settings(90, 5, &["clear"], &[], "work_email", 0),
            now,
            now,
        );
        assert_eq!(email_match_ok.outcome(), Outcome::Passed);

        // 4. Multi-HR screening disagreement (BambooHR clear vs Deel adverse) fails closed BOTH
        //    with ImportState::Missing and when a clear CSV import is also present.
        let mut b_scr = person(
            "b-s",
            "scr@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        );
        b_scr.screening = Some(PersonScreening {
            record_id: Some("hr-b".to_owned()),
            status: "completed".to_owned(),
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        });
        let mut d_scr = b_scr.clone();
        d_scr.id = "d-s".to_owned();
        d_scr.screening = Some(PersonScreening {
            record_id: Some("hr-d".to_owned()),
            status: "completed".to_owned(),
            outcome_category: Some("adverse".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        });
        let scr_roster = compose_two(bamboo_as_of, vec![b_scr], deel_as_of, vec![d_scr]);
        let settings = bg_settings(90, 5, &["clear"], &[], "work_email", 0);

        for import in [
            ImportState::Missing,
            screening_complete(vec![ScreeningRecord {
                work_email: Some("scr@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("csv-1".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 3, 9)),
            }]),
        ] {
            let res = evaluate_background_check(
                "ws-412-12",
                Some(&scr_roster),
                &import,
                &settings,
                now,
                now,
            );
            assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
            assert!(res.observations().iter().any(|o| {
                o.detail.contains("'screening'") && o.detail.contains("BambooHR and Deel")
            }));
            assert_replays("ws-412-12", &res);
        }

        // 5. Active-overrides-leaver screening conflict (BambooHR active clear vs Deel leaver
        //    adverse) still fails closed rather than dropping the leaver's adverse screening.
        let mut b_act = person(
            "b-al",
            "al@example.test",
            Status::Active,
            Some(date(2026, 3, 10)),
        );
        b_act.screening = Some(PersonScreening {
            record_id: Some("hr-b-al".to_owned()),
            status: "completed".to_owned(),
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        });
        let mut d_leaver = person(
            "d-al",
            "al@example.test",
            Status::Leaver,
            Some(date(2025, 1, 1)),
        );
        d_leaver.end_date = Some(date(2025, 12, 31));
        d_leaver.screening = Some(PersonScreening {
            record_id: Some("hr-d-al".to_owned()),
            status: "completed".to_owned(),
            outcome_category: Some("adverse".to_owned()),
            completed_on: Some(date(2024, 12, 20)),
        });
        let active_leaver_roster =
            compose_two(bamboo_as_of, vec![b_act], deel_as_of, vec![d_leaver]);
        let al_res = evaluate_background_check(
            "ws-412-12",
            Some(&active_leaver_roster),
            &ImportState::Missing,
            &settings,
            now,
            now,
        );
        assert_eq!(al_res.outcome(), Outcome::InsufficientEvidence);
        assert!(al_res.observations().iter().any(|o| {
            o.detail.contains("'screening'") && o.detail.contains("BambooHR and Deel")
        }));
        assert_replays("ws-412-12", &al_res);
    }
}

#[test]
fn privacy_scrubbing_hris_screening_validation_unknown_status_and_hris_csv_conflict() {
    let now = utc(2026, 3, 20);
    let bg = bg_settings(90, 5, &["clear"], &[], "work_email", 0);
    let hire = hire_settings(90, 30, &[], &[], 0);
    let annual = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg,
        training_on_hire: &hire,
        training_annual: &annual,
    };

    // 1. RecordedRoster::from scrubs invalid PersonScreening across person.screening,
    //    person.sources[*].screening, and roster.conflicts[*].records[*].screening so ZERO raw
    //    URL/path/control bytes ever enter Receipt or observations, while replay stays
    //    InsufficientEvidence (and valid-vs-scrubbed multi-HR still triggers field_conflict).
    let mut bad_joiner = person(
        "emp-url",
        "url@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    bad_joiner.screening = Some(PersonScreening {
        record_id: Some("www.checkr.com/reports/alice-ssn.pdf".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    });
    let mut bad_old_person = person(
        "emp-old",
        "old@example.test",
        Status::Active,
        Some(date(2023, 1, 1)),
    );
    bad_old_person.screening = Some(PersonScreening {
        record_id: Some("/var/hr/reports/old-secret.pdf".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2022, 12, 20)),
    });
    let mut mixed_sources_joiner = person(
        "bamboohr:mix",
        "mix@example.test",
        Status::Active,
        Some(date(2026, 3, 11)),
    );
    mixed_sources_joiner.sources = vec![
        PersonSource {
            provider: Provider::Bamboohr,
            person_id: "mix-b".to_owned(),
            status: Status::Active,
            source_status: "Active".to_owned(),
            start_date: Some(date(2026, 3, 11)),
            end_date: None,
            department: None,
            title: None,
            country: None,
            candidate_id: None,
            screening: Some(PersonScreening {
                record_id: Some("chk-ok".to_owned()),
                status: "completed".to_owned(),
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 3, 9)),
            }),
        },
        PersonSource {
            provider: Provider::Deel,
            person_id: "mix-d".to_owned(),
            status: Status::Active,
            source_status: "active".to_owned(),
            start_date: Some(date(2026, 3, 11)),
            end_date: None,
            department: None,
            title: None,
            country: None,
            candidate_id: None,
            screening: Some(PersonScreening {
                record_id: None,
                status: "blob:uuid-secret".to_owned(),
                outcome_category: None,
                completed_on: None,
            }),
        },
    ];
    let raw_recorded = Recorded {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: utc(2026, 3, 19),
            complete: true,
            people: vec![bad_joiner, bad_old_person, mixed_sources_joiner],
            sources: Vec::new(),
            conflicts: vec![PersonConflict {
                work_email: "conflict@example.test".to_owned(),
                kind: ConflictKind::ConflictingStartDate,
                records: vec![PersonSource {
                    provider: Provider::Deel,
                    person_id: "c-1".to_owned(),
                    status: Status::Active,
                    source_status: "active".to_owned(),
                    start_date: Some(date(2026, 3, 1)),
                    end_date: None,
                    department: None,
                    title: None,
                    country: None,
                    candidate_id: None,
                    screening: Some(PersonScreening {
                        record_id: Some("chk\ncontrol-secret".to_owned()),
                        status: "completed".to_owned(),
                        outcome_category: Some("clear".to_owned()),
                        completed_on: None,
                    }),
                }],
            }],
        },
    };
    let scrubbed = RecordedRoster::from(raw_recorded);
    assert_eq!(
        scrubbed.roster.people[0].screening.as_ref().unwrap().status,
        INVALID_HRIS_SCREENING_SENTINEL
    );
    assert_eq!(
        scrubbed.roster.people[1].screening.as_ref().unwrap().status,
        INVALID_HRIS_SCREENING_SENTINEL
    );
    assert_eq!(
        scrubbed.roster.people[2].sources[1]
            .screening
            .as_ref()
            .unwrap()
            .status,
        INVALID_HRIS_SCREENING_SENTINEL
    );
    assert_eq!(
        scrubbed.roster.conflicts[0].records[0]
            .screening
            .as_ref()
            .unwrap()
            .status,
        INVALID_HRIS_SCREENING_SENTINEL
    );

    let inputs = RunInputs {
        roster: Some(scrubbed),
        screening_import: ImportState::Missing,
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let evaluated = evaluate_run("ws-412-17", &inputs, run_settings, now, now);
    assert_eq!(
        evaluated.background_check.outcome(),
        Outcome::InsufficientEvidence
    );
    assert!(
        evaluated
            .background_check
            .observations()
            .iter()
            .any(|o| o.label == "Joiner HRIS screening field invalid")
    );
    assert!(
        evaluated
            .background_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("'screening'") && o.detail.contains("BambooHR and Deel"))
    );
    let receipt = Receipt::from_evaluated("ws-412-17", now, now, inputs, run_settings, &evaluated);
    let receipt_json = serde_json::to_string(&receipt).unwrap();
    let export_json =
        serde_json::to_string(&portable::export("ws-412-17", &evaluated.background_check).unwrap())
            .unwrap();
    for secret in [
        "checkr.com",
        "alice-ssn",
        "/var/hr",
        "old-secret",
        "uuid-secret",
        "control-secret",
    ] {
        assert!(!receipt_json.contains(secret), "receipt leaked {secret}");
        assert!(!export_json.contains(secret), "export leaked {secret}");
    }
    let replayed = receipt.replay();
    assert_eq!(replayed.outcomes, evaluated.outcomes);

    // 2. Direct un-scrubbed RecordedRoster literal with bad Person.screening STILL fails closed
    //    even when a valid CSV row matches the joiner, with zero raw bytes in observations!
    let mut direct_bad = person(
        "emp-direct",
        "direct@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    direct_bad.screening = Some(PersonScreening {
        record_id: Some("s3:secret-bucket".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    });
    let direct_res = evaluate_background_check(
        "ws-412-17",
        Some(&roster(utc(2026, 3, 19), true, vec![direct_bad])),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("direct@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("csv-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        }]),
        &bg,
        now,
        now,
    );
    assert_eq!(direct_res.outcome(), Outcome::InsufficientEvidence);
    let direct_json = serde_json::to_string(&direct_res).unwrap();
    assert!(!direct_json.contains("secret-bucket"));

    // 3. Unit ScreeningStatus::Unknown from CSV emits ZERO raw unrecognized status text.
    let unknown_csv = parse_screening_csv(
        b"work_email,record_id,status,outcome_category,completed_on\n\
          alice@example.test,chk-unk,adverse: SECRET_NOTES_777,,\n",
    )
    .unwrap();
    assert_eq!(unknown_csv.records[0].status, ScreeningStatus::Unknown);
    let unknown_res = evaluate_background_check(
        "ws-412-17",
        Some(&roster(
            utc(2026, 3, 19),
            true,
            vec![person(
                "emp-1",
                "alice@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            )],
        )),
        &screening_complete(unknown_csv.records),
        &bg,
        now,
        now,
    );
    assert_eq!(unknown_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        !serde_json::to_string(&unknown_res)
            .unwrap()
            .contains("SECRET_NOTES_777")
    );

    // 4. HRIS adverse vs CSV clear conflict -> InsufficientEvidence (never silently drops HRIS
    //    adverse in favour of CSV clear!), while agreeing HRIS + CSV -> Passed.
    let mut hris_adverse = person(
        "emp-conflict",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    hris_adverse.screening = Some(PersonScreening {
        record_id: Some("hris-1".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("adverse".to_owned()),
        completed_on: Some(date(2026, 3, 8)),
    });
    let clear_csv = screening_complete(vec![ScreeningRecord {
        work_email: Some("alice@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("csv-clear".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 8)),
    }]);
    let conflict_res = evaluate_background_check(
        "ws-412-17",
        Some(&roster(utc(2026, 3, 19), true, vec![hris_adverse])),
        &clear_csv,
        &bg,
        now,
        now,
    );
    assert_eq!(conflict_res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        conflict_res
            .observations()
            .iter()
            .any(|o| o.label == "Joiner screening conflict between HRIS and import")
    );
    assert_replays("ws-412-17", &conflict_res);

    let mut hris_agrees = person(
        "emp-agree",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    hris_agrees.screening = Some(PersonScreening {
        record_id: Some("hris-agree".to_owned()),
        status: "completed".to_owned(),
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 8)),
    });
    let agree_res = evaluate_background_check(
        "ws-412-17",
        Some(&roster(utc(2026, 3, 19), true, vec![hris_agrees])),
        &clear_csv,
        &bg,
        now,
        now,
    );
    assert_eq!(agree_res.outcome(), Outcome::Passed);
    assert_replays("ws-412-17", &agree_res);
}

#[test]
fn replay_rejects_forged_complete_coverage_empty_accepted_and_dated_undated_mutations() {
    let now = utc(2026, 3, 30);
    let joiner = person(
        "emp-j",
        "joiner@example.test",
        Status::Active,
        Some(date(2026, 2, 1)),
    );
    let tenured = person(
        "emp-t",
        "tenured@example.test",
        Status::Active,
        Some(date(2024, 1, 1)),
    );
    let r = roster(
        utc(2026, 3, 29),
        true,
        vec![joiner.clone(), tenured.clone()],
    );

    // 1. Forged CoverageState::Complete with omitted blockingSettings on genuinely blocked
    //    Rule 1, Rule 2, and Rule 3 bundles is rejected by replay_judged!
    let bg_blocked = evaluate_background_check(
        "ws-412-8",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("joiner@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 2, 1)),
        }]),
        &unset_setting(
            bg_settings(90, 5, &["clear"], &[], "work_email", 0),
            ACCEPTED_OUTCOMES.key,
        ),
        now,
        now,
    );
    assert_eq!(bg_blocked.blocking_settings(), &[ACCEPTED_OUTCOMES.key]);
    assert_replays("ws-412-8", &bg_blocked);

    let hire_blocked = evaluate_training_on_hire(
        "ws-412-8",
        Some(&r),
        &training_complete(vec![TrainingImportRecord {
            work_email: "joiner@example.test".to_owned(),
            record_id: Some("enr-1".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2026, 2, 10)),
        }]),
        &unset_setting(hire_settings(90, 30, &[], &[], 0), TRAINING_DUE_DAYS.key),
        now,
        now,
    );
    assert_eq!(hire_blocked.blocking_settings(), &[TRAINING_DUE_DAYS.key]);
    assert_replays("ws-412-8", &hire_blocked);

    let annual_blocked = evaluate_training_annual(
        "ws-412-8",
        Some(&r),
        &training_complete(vec![TrainingImportRecord {
            work_email: "tenured@example.test".to_owned(),
            record_id: Some("enr-2".to_owned()),
            content_name: Some("Annual".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2024, 6, 1)),
        }]),
        &[],
        &unset_setting(
            annual_settings(365, &[], &[], 0),
            EXEMPT_ROLES_OR_COUNTRIES.key,
        ),
        now,
        now,
    );
    assert_eq!(
        annual_blocked.blocking_settings(),
        &[EXEMPT_ROLES_OR_COUNTRIES.key]
    );
    assert_replays("ws-412-8", &annual_blocked);

    for blocked in [&bg_blocked, &hire_blocked, &annual_blocked] {
        let mut forged = portable::export("ws-412-8", blocked).unwrap();
        forged.record["coverage"] = json!({ "state": "complete", "reasons": [] });
        forged
            .record
            .as_object_mut()
            .unwrap()
            .remove("blockingSettings");
        assert!(
            readdress(forged).replay_judged(RULES, &JUDGES).is_err(),
            "rule {} must reject forged Complete coverage when blocking settings exist",
            blocked.collection().rule.id
        );
    }

    // 2. Forged Rule 1 bundle with accepted_outcomes = State::None + completed_accepted_count = 1
    //    + outcome = Passed is rejected even with matching sha256("[]")!
    let bg_none_accepted = evaluate_background_check(
        "ws-412-8",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("joiner@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 2, 1)),
        }]),
        &bg_settings(90, 5, &[], &[], "work_email", 0),
        now,
        now,
    );
    assert_eq!(bg_none_accepted.outcome(), Outcome::Failed);
    assert_replays("ws-412-8", &bg_none_accepted);

    let mut forged_empty_acc = portable::export("ws-412-8", &bg_none_accepted).unwrap();
    forged_empty_acc.record["outcome"] = Value::String("passed".to_owned());
    forged_empty_acc.record["judged"] = serde_json::to_value(BackgroundCheckJudgedInputs {
        evaluated: true,
        in_scope: 1,
        completed_accepted_count: 1,
        max_completed_accepted_days_late: Some(0),
        accepted_outcomes_sha256: Some(sha256_hex(b"[]")),
        ..BackgroundCheckJudgedInputs::default()
    })
    .unwrap();
    assert!(
        readdress(forged_empty_acc)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // 3. Rule 2 dated+undated mutation of training_due_days in BOTH directions is rejected.
    let hire_dated_undated_import = training_complete(vec![
        TrainingImportRecord {
            work_email: "joiner@example.test".to_owned(),
            record_id: Some("enr-dated".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2026, 3, 13)), // 40 days after 2026-02-01
        },
        TrainingImportRecord {
            work_email: "joiner@example.test".to_owned(),
            record_id: Some("enr-undated".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: None,
        },
    ]);
    let hire_tight = evaluate_training_on_hire(
        "ws-412-8",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner.clone()])),
        &hire_dated_undated_import,
        &hire_settings(90, 30, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(hire_tight.outcome(), Outcome::InsufficientEvidence);
    assert_replays("ws-412-8", &hire_tight);
    let mut hire_loosened = portable::export("ws-412-8", &hire_tight).unwrap();
    for setting in hire_loosened.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == TRAINING_DUE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 45 });
        }
    }
    assert!(
        readdress(hire_loosened)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    let hire_loose = evaluate_training_on_hire(
        "ws-412-8",
        Some(&roster(utc(2026, 3, 29), true, vec![joiner.clone()])),
        &hire_dated_undated_import,
        &hire_settings(90, 45, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(hire_loose.outcome(), Outcome::Passed);
    assert_replays("ws-412-8", &hire_loose);
    let mut hire_tightened = portable::export("ws-412-8", &hire_loose).unwrap();
    for setting in hire_tightened.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == TRAINING_DUE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 30 });
        }
    }
    assert!(
        readdress(hire_tightened)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // 4. Rule 2 no_record partition rejects BOTH tightening and loosening training_due_days.
    let joiner_not_due = person(
        "emp-nd",
        "notdue@example.test",
        Status::Active,
        Some(date(2026, 3, 20)), // 10 days ago
    );
    let joiner_past_due = person(
        "emp-pd",
        "pastdue@example.test",
        Status::Active,
        Some(date(2026, 2, 18)), // 40 days ago
    );
    let hire_partition = evaluate_training_on_hire(
        "ws-412-8",
        Some(&roster(
            utc(2026, 3, 29),
            true,
            vec![joiner_not_due, joiner_past_due],
        )),
        &training_complete(vec![TrainingImportRecord {
            work_email: "other@example.test".to_owned(),
            record_id: Some("enr-x".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &hire_settings(90, 30, &[], &[], 1),
        now,
        now,
    );
    assert_eq!(hire_partition.outcome(), Outcome::Failed);
    assert_replays("ws-412-8", &hire_partition);
    for mutated_due in [5u16, 45u16] {
        let mut mutated = portable::export("ws-412-8", &hire_partition).unwrap();
        for setting in mutated.record["settings"].as_array_mut().unwrap() {
            if setting["key"] == TRAINING_DUE_DAYS.key {
                setting["value"] = json!({ "kind": "days", "days": mutated_due });
            }
        }
        assert!(readdress(mutated).replay_judged(RULES, &JUDGES).is_err());
    }
    let mut mutated_unset = portable::export("ws-412-8", &hire_partition).unwrap();
    for setting in mutated_unset.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == TRAINING_DUE_DAYS.key {
            let map = setting.as_object_mut().unwrap();
            map.insert("state".to_owned(), Value::String("unset".to_owned()));
            map.remove("value");
        }
    }
    assert!(
        readdress(mutated_unset)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    // 5. Rule 3 dated+undated mutation of recurrence_days in BOTH directions is rejected.
    let annual_dated_undated_import = training_complete(vec![
        TrainingImportRecord {
            work_email: "tenured@example.test".to_owned(),
            record_id: Some("enr-dated".to_owned()),
            content_name: Some("Annual".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2025, 2, 23)), // 400 days before 2026-03-30
        },
        TrainingImportRecord {
            work_email: "tenured@example.test".to_owned(),
            record_id: Some("enr-undated".to_owned()),
            content_name: Some("Annual".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: None,
        },
    ]);
    let annual_tight = evaluate_training_annual(
        "ws-412-8",
        Some(&roster(utc(2026, 3, 29), true, vec![tenured.clone()])),
        &annual_dated_undated_import,
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(annual_tight.outcome(), Outcome::InsufficientEvidence);
    assert_replays("ws-412-8", &annual_tight);
    let mut annual_loosened = portable::export("ws-412-8", &annual_tight).unwrap();
    for setting in annual_loosened.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == RECURRENCE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 450 });
        }
    }
    assert!(
        readdress(annual_loosened)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );

    let annual_loose = evaluate_training_annual(
        "ws-412-8",
        Some(&roster(utc(2026, 3, 29), true, vec![tenured])),
        &annual_dated_undated_import,
        &[],
        &annual_settings(450, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(annual_loose.outcome(), Outcome::Passed);
    assert_replays("ws-412-8", &annual_loose);
    let mut annual_tightened = portable::export("ws-412-8", &annual_loose).unwrap();
    for setting in annual_tightened.record["settings"].as_array_mut().unwrap() {
        if setting["key"] == RECURRENCE_DAYS.key {
            setting["value"] = json!({ "kind": "days", "days": 365 });
        }
    }
    assert!(
        readdress(annual_tightened)
            .replay_judged(RULES, &JUDGES)
            .is_err()
    );
}

#[test]
fn bounded_judged_inputs_fit_portable_64kib_limit_at_extreme_cardinality() {
    let now = utc(2026, 3, 30);
    let today = now.date_naive();

    // 1. Rule 1: 500 joiners with 500 distinct 64-character outcome categories.
    let bg_people: Vec<Person> = (0..500u32)
        .map(|i| {
            person(
                &format!("bg-{i:04}"),
                &format!("bg-{i:04}@example.test"),
                Status::Active,
                Some(date(2026, 3, 10)),
            )
        })
        .collect();
    let bg_records: Vec<ScreeningRecord> = (0..500u32)
        .map(|i| ScreeningRecord {
            work_email: Some(format!("bg-{i:04}@example.test")),
            candidate_id: None,
            person_id: None,
            record_id: Some(format!("chk-{i:04}")),
            status: ScreeningStatus::Completed,
            outcome_category: Some(format!("rejected-{i:04}-{}", "x".repeat(50))),
            completed_on: Some(date(2026, 3, 9)),
        })
        .collect();
    let bg_res = evaluate_background_check(
        "ws-412-18",
        Some(&roster(utc(2026, 3, 29), true, bg_people)),
        &screening_complete(bg_records),
        &bg_settings(90, 5, &["clear"], &[], "work_email", 0),
        now,
        now,
    );
    assert_eq!(bg_res.outcome(), Outcome::Failed);
    let bg_bundle = assert_replays("ws-412-18", &bg_res);
    let bg_judged_bytes = serde_json::to_vec(&bg_bundle.record["judged"])
        .unwrap()
        .len();
    assert!(
        bg_judged_bytes < 512,
        "Rule 1 judged inputs must stay O(1), got {bg_judged_bytes} bytes"
    );

    // 2. Rule 2: 1,000 joiners across 1,000 distinct days_since_start values.
    let hire_people: Vec<Person> = (0..1_000u64)
        .map(|d| {
            let start = today.checked_sub_days(Days::new(d)).unwrap();
            person(
                &format!("hire-{d:04}"),
                &format!("hire-{d:04}@example.test"),
                Status::Active,
                Some(start),
            )
        })
        .collect();
    let hire_res = evaluate_training_on_hire(
        "ws-412-18",
        Some(&roster(utc(2026, 3, 29), true, hire_people)),
        &training_complete(vec![TrainingImportRecord {
            work_email: "other@example.test".to_owned(),
            record_id: Some("enr-x".to_owned()),
            content_name: Some("Onboarding".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2026, 3, 1)),
        }]),
        &hire_settings(1_200, 30, &[], &[], 1_200),
        now,
        now,
    );
    assert_eq!(hire_res.outcome(), Outcome::Failed);
    let hire_bundle = assert_replays("ws-412-18", &hire_res);
    let hire_judged_bytes = serde_json::to_vec(&hire_bundle.record["judged"])
        .unwrap()
        .len();
    assert!(
        hire_judged_bytes < 600,
        "Rule 2 judged inputs must stay O(1), got {hire_judged_bytes} bytes"
    );

    // 3. Rule 3: 1,500 tenured active people across 1,500 distinct completion ages.
    let annual_people: Vec<Person> = (0..1_500u64)
        .map(|i| {
            person(
                &format!("ann-{i:04}"),
                &format!("ann-{i:04}@example.test"),
                Status::Active,
                Some(date(2000, 1, 1)),
            )
        })
        .collect();
    let annual_records: Vec<TrainingImportRecord> = (0..1_500u64)
        .map(|i| TrainingImportRecord {
            work_email: format!("ann-{i:04}@example.test"),
            record_id: Some(format!("enr-{i:04}")),
            content_name: Some("Annual".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(today.checked_sub_days(Days::new(i + 1)).unwrap()),
        })
        .collect();
    let annual_res = evaluate_training_annual(
        "ws-412-18",
        Some(&roster(utc(2026, 3, 29), true, annual_people)),
        &training_complete(annual_records),
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(annual_res.outcome(), Outcome::Failed);
    let annual_bundle = assert_replays("ws-412-18", &annual_res);
    let annual_judged_bytes = serde_json::to_vec(&annual_bundle.record["judged"])
        .unwrap()
        .len();
    assert!(
        annual_judged_bytes < 512,
        "Rule 3 judged inputs must stay O(1), got {annual_judged_bytes} bytes"
    );
}

#[test]
fn confirmed_failure_with_exempt_set_fails_despite_unrelated_unset_settings() {
    let now = utc(2026, 3, 30);
    let p1 = person(
        "emp-1",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    let p2 = person(
        "emp-2",
        "bob@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    let r = roster(utc(2026, 3, 29), true, vec![p1, p2]);

    // Rule 1a: rejected outcome + late clear joiner, exempt=None, tolerance=UNSET -> Failed!
    let bg_tol_unset = unset_setting(
        bg_settings(90, 5, &["clear"], &[], "work_email", 0),
        START_DATE_TOLERANCE_DAYS.key,
    );
    let res1a = evaluate_background_check(
        "ws-412-20",
        Some(&r),
        &screening_complete(vec![
            ScreeningRecord {
                work_email: Some("alice@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("chk-1".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("adverse".to_owned()),
                completed_on: Some(date(2026, 3, 8)),
            },
            ScreeningRecord {
                work_email: Some("bob@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("chk-2".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 3, 15)),
            },
        ]),
        &bg_tol_unset,
        now,
        now,
    );
    assert_eq!(res1a.outcome(), Outcome::Failed);
    assert_eq!(res1a.collection().coverage.state(), CoverageState::Complete);
    assert!(res1a.blocking_settings().is_empty());
    assert_replays("ws-412-20", &res1a);

    // Rule 1b: unmatched within limit (1 <= 1) + completed joiner with accepted_outcomes=UNSET
    //          and tolerance=UNSET -> still Failed because unmatched <= limit cannot be cured!
    let bg_acc_tol_unset = unset_setting(
        unset_setting(
            bg_settings(90, 5, &["clear"], &[], "work_email", 1),
            ACCEPTED_OUTCOMES.key,
        ),
        START_DATE_TOLERANCE_DAYS.key,
    );
    let res1b = evaluate_background_check(
        "ws-412-20",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("bob@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-2".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 15)),
        }]),
        &bg_acc_tol_unset,
        now,
        now,
    );
    assert_eq!(res1b.outcome(), Outcome::Failed);
    assert_eq!(res1b.collection().coverage.state(), CoverageState::Complete);
    assert_replays("ws-412-20", &res1b);

    // Rule 1c: rejected outcome + unmatched joiner with max_unmatched=UNSET -> MUST stay
    //          InsufficientEvidence because max_unmatched=0 would overturn into InsufficientEvidence.
    let bg_max_unset = unset_setting(
        bg_settings(90, 5, &["clear"], &[], "work_email", 1),
        MAX_UNMATCHED_RECORDS.key,
    );
    let res1c = evaluate_background_check(
        "ws-412-20",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("adverse".to_owned()),
            completed_on: Some(date(2026, 3, 8)),
        }]),
        &bg_max_unset,
        now,
        now,
    );
    assert_eq!(res1c.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(res1c.blocking_settings(), &[MAX_UNMATCHED_RECORDS.key]);
    assert_replays("ws-412-20", &res1c);

    // Rule 2a: explicit PastDue + Incomplete joiner with exempt=None and training_due_days=UNSET -> Failed!
    let hire_due_unset = unset_setting(hire_settings(90, 30, &[], &[], 0), TRAINING_DUE_DAYS.key);
    let res2a = evaluate_training_on_hire(
        "ws-412-20",
        Some(&r),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "alice@example.test".to_owned(),
                record_id: Some("enr-1".to_owned()),
                content_name: Some("Onboarding".to_owned()),
                status: TrainingStatus::PastDue,
                completed_on: None,
            },
            TrainingImportRecord {
                work_email: "bob@example.test".to_owned(),
                record_id: Some("enr-2".to_owned()),
                content_name: Some("Onboarding".to_owned()),
                status: TrainingStatus::Incomplete,
                completed_on: None,
            },
        ]),
        &hire_due_unset,
        now,
        now,
    );
    assert_eq!(res2a.outcome(), Outcome::Failed);
    assert_eq!(res2a.collection().coverage.state(), CoverageState::Complete);
    assert!(res2a.blocking_settings().is_empty());
    assert_replays("ws-412-20", &res2a);

    // Rule 2b: explicit PastDue + no-record joiner with training_due_days=UNSET:
    //          max_unmatched=1 -> Failed; max_unmatched=0 -> InsufficientEvidence (could overturn!).
    let only_alice_past_due = training_complete(vec![TrainingImportRecord {
        work_email: "alice@example.test".to_owned(),
        record_id: Some("enr-1".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::PastDue,
        completed_on: None,
    }]);
    let hire_due_unset_allow_1 =
        unset_setting(hire_settings(90, 30, &[], &[], 1), TRAINING_DUE_DAYS.key);
    let res2b_fail = evaluate_training_on_hire(
        "ws-412-20",
        Some(&r),
        &only_alice_past_due,
        &hire_due_unset_allow_1,
        now,
        now,
    );
    assert_eq!(res2b_fail.outcome(), Outcome::Failed);
    assert_replays("ws-412-20", &res2b_fail);

    let res2b_blocked = evaluate_training_on_hire(
        "ws-412-20",
        Some(&r),
        &only_alice_past_due,
        &hire_due_unset,
        now,
        now,
    );
    assert_eq!(res2b_blocked.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(res2b_blocked.blocking_settings(), &[TRAINING_DUE_DAYS.key]);
    assert_replays("ws-412-20", &res2b_blocked);
}

#[test]
fn training_annual_fails_closed_when_active_and_leaver_share_work_email() {
    let now = utc(2026, 3, 30);
    let active = person(
        "emp-active",
        "shared@example.test",
        Status::Active,
        Some(date(2024, 1, 1)),
    );
    let mut leaver = person(
        "emp-leaver",
        "shared@example.test",
        Status::Leaver,
        Some(date(2020, 1, 1)),
    );
    leaver.end_date = Some(date(2023, 12, 31));

    let res = evaluate_training_annual(
        "ws-412-21",
        Some(&roster(utc(2026, 3, 29), true, vec![active, leaver])),
        &training_complete(vec![TrainingImportRecord {
            work_email: "shared@example.test".to_owned(),
            record_id: Some("enr-1".to_owned()),
            content_name: Some("Annual".to_owned()),
            status: TrainingStatus::Completed,
            completed_on: Some(date(2026, 1, 15)),
        }]),
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );
    assert_eq!(res.outcome(), Outcome::InsufficientEvidence);
    assert!(
        res.observations()
            .iter()
            .any(|o| o.label == "Active person email ambiguous")
    );
    assert_replays("ws-412-21", &res);
}

#[test]
fn training_on_hire_rehire_ignores_prior_employment_completion_and_catches_overdue_incomplete() {
    let now = utc(2026, 3, 30);
    let rehire = person(
        "emp-rehire",
        "rehire@example.test",
        Status::Active,
        Some(date(2026, 2, 1)), // 57 days ago (> 30 due days)
    );
    let r = roster(utc(2026, 3, 29), true, vec![rehire]);

    // 1. Rehire with 2022 Completed + 2026 overdue Incomplete -> Failed (never passes on 2022!).
    let rehire_overdue = evaluate_training_on_hire(
        "ws-412-22",
        Some(&r),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-2022".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2022, 5, 10)),
            },
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-2026".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Incomplete,
                completed_on: None,
            },
        ]),
        &hire_settings(90, 30, &["Security Onboarding"], &[], 0),
        now,
        now,
    );
    assert_eq!(rehire_overdue.outcome(), Outcome::Failed);
    assert!(
        rehire_overdue
            .observations()
            .iter()
            .any(|o| o.label == "Joiner training incomplete past due")
    );
    assert_replays("ws-412-22", &rehire_overdue);

    // 2. Rehire with ONLY 2022 Completed and no 2026 enrolment -> treated as no current-hire
    //    record past due: Failed when max_unmatched >= 1, InsufficientEvidence when 0.
    let only_2022 = training_complete(vec![TrainingImportRecord {
        work_email: "rehire@example.test".to_owned(),
        record_id: Some("enr-2022".to_owned()),
        content_name: Some("Security Onboarding".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2022, 5, 10)),
    }]);
    let rehire_fail = evaluate_training_on_hire(
        "ws-412-22",
        Some(&r),
        &only_2022,
        &hire_settings(90, 30, &["Security Onboarding"], &[], 1),
        now,
        now,
    );
    assert_eq!(rehire_fail.outcome(), Outcome::Failed);
    assert_replays("ws-412-22", &rehire_fail);

    let rehire_over_limit = evaluate_training_on_hire(
        "ws-412-22",
        Some(&r),
        &only_2022,
        &hire_settings(90, 30, &["Security Onboarding"], &[], 0),
        now,
        now,
    );
    assert_eq!(rehire_over_limit.outcome(), Outcome::InsufficientEvidence);
    assert_replays("ws-412-22", &rehire_over_limit);

    // 3. Rehire who completed 2026 onboarding on time (2026-02-10) -> Passed!
    let rehire_pass = evaluate_training_on_hire(
        "ws-412-22",
        Some(&r),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-2022".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2022, 5, 10)),
            },
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-2026".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 2, 10)),
            },
        ]),
        &hire_settings(90, 30, &["Security Onboarding"], &[], 0),
        now,
        now,
    );
    assert_eq!(rehire_pass.outcome(), Outcome::Passed);
    assert_replays("ws-412-22", &rehire_pass);

    // 4. Current-hire Completed module + overdue active Incomplete module -> Failed!
    let partial_modules = evaluate_training_on_hire(
        "ws-412-22",
        Some(&r),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-mod1".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 2, 10)),
            },
            TrainingImportRecord {
                work_email: "rehire@example.test".to_owned(),
                record_id: Some("enr-mod2".to_owned()),
                content_name: Some("Security Onboarding".to_owned()),
                status: TrainingStatus::Incomplete,
                completed_on: None,
            },
        ]),
        &hire_settings(90, 30, &["Security Onboarding"], &[], 0),
        now,
        now,
    );
    assert_eq!(partial_modules.outcome(), Outcome::Failed);
    assert_replays("ws-412-22", &partial_modules);
}

#[test]
fn summary_counts_reconcile_to_in_scope_including_pending_and_waiting_joiners() {
    let now = utc(2026, 3, 20);

    // Rule 1: 1 pending-within-tolerance joiner -> summary must report 1 undecided (not 0!).
    let r1 = roster(
        utc(2026, 3, 19),
        true,
        vec![person(
            "emp-p",
            "pending@example.test",
            Status::Active,
            Some(date(2026, 3, 18)),
        )],
    );
    let bg_pending = evaluate_background_check(
        "ws-412-32",
        Some(&r1),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("pending@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-p".to_owned()),
            status: ScreeningStatus::Pending,
            outcome_category: None,
            completed_on: None,
        }]),
        &bg_settings(90, 5, &["clear"], &[], "work_email", 0),
        now,
        now,
    );
    let bg_summary = bg_pending
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        bg_summary.detail.contains("Checked 1 joiner(s)")
            && bg_summary
                .detail
                .contains("0 passed, 0 failed, 0 unmatched joiner(s), 1 undecided, 0 exempt"),
        "Rule 1 pending-within-tolerance summary must sum to in_scope: {}",
        bg_summary.detail
    );

    // Rule 1: waiting on accepted_outcomes + waiting on tolerance -> 2 undecided of 2 joiners!
    let r1_wait = roster(
        utc(2026, 3, 19),
        true,
        vec![
            person(
                "emp-w1",
                "w1@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
            person(
                "emp-w2",
                "w2@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
        ],
    );
    let bg_wait = evaluate_background_check(
        "ws-412-32",
        Some(&r1_wait),
        &screening_complete(vec![
            ScreeningRecord {
                work_email: Some("w1@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("chk-w1".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 3, 12)),
            },
            ScreeningRecord {
                work_email: Some("w2@example.test".to_owned()),
                candidate_id: None,
                person_id: None,
                record_id: Some("chk-w2".to_owned()),
                status: ScreeningStatus::Pending,
                outcome_category: None,
                completed_on: None,
            },
        ]),
        &unset_setting(
            bg_settings(90, 5, &["clear"], &[], "work_email", 0),
            START_DATE_TOLERANCE_DAYS.key,
        ),
        now,
        now,
    );
    let bg_wait_summary = bg_wait
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        bg_wait_summary.detail.contains("Checked 2 joiner(s)")
            && bg_wait_summary
                .detail
                .contains("0 passed, 0 failed, 0 unmatched joiner(s), 2 undecided, 0 exempt"),
        "Rule 1 waiting-on-tolerance summary must sum to in_scope: {}",
        bg_wait_summary.detail
    );

    // Rule 2: 3 joiners waiting on unset training_due_days (no-record, incomplete, late completed)
    //         -> summary must report 3 undecided of 3 joiners!
    let r2_wait = roster(
        utc(2026, 3, 19),
        true,
        vec![
            person(
                "emp-nr",
                "nr@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
            person(
                "emp-inc",
                "inc@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
            person(
                "emp-comp",
                "comp@example.test",
                Status::Active,
                Some(date(2026, 3, 10)),
            ),
        ],
    );
    let hire_wait = evaluate_training_on_hire(
        "ws-412-32",
        Some(&r2_wait),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "inc@example.test".to_owned(),
                record_id: Some("enr-inc".to_owned()),
                content_name: Some("Onboarding".to_owned()),
                status: TrainingStatus::Incomplete,
                completed_on: None,
            },
            TrainingImportRecord {
                work_email: "comp@example.test".to_owned(),
                record_id: Some("enr-comp".to_owned()),
                content_name: Some("Onboarding".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2026, 3, 15)),
            },
        ]),
        &unset_setting(hire_settings(90, 30, &[], &[], 0), TRAINING_DUE_DAYS.key),
        now,
        now,
    );
    let hire_summary = hire_wait
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        hire_summary.detail.contains("Checked 3 joiner(s)")
            && hire_summary.detail.contains(
                "0 completed on time, 0 not due yet, 0 failed (0 past-due never enrolled), 3 undecided, 0 exempt"
            ),
        "Rule 2 waiting-on-due-days summary must sum to in_scope: {}",
        hire_summary.detail
    );

    // Rule 3: 1 tenured active person with expired dated + undated completion -> 1 undecided of 1!
    let r3 = roster(
        utc(2026, 3, 19),
        true,
        vec![person(
            "emp-t",
            "tenured@example.test",
            Status::Active,
            Some(date(2024, 1, 1)),
        )],
    );
    let ann_undated = evaluate_training_annual(
        "ws-412-32",
        Some(&r3),
        &training_complete(vec![
            TrainingImportRecord {
                work_email: "tenured@example.test".to_owned(),
                record_id: Some("enr-old".to_owned()),
                content_name: Some("Annual".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: Some(date(2024, 6, 1)),
            },
            TrainingImportRecord {
                work_email: "tenured@example.test".to_owned(),
                record_id: Some("enr-u".to_owned()),
                content_name: Some("Annual".to_owned()),
                status: TrainingStatus::Completed,
                completed_on: None,
            },
        ]),
        &[],
        &annual_settings(365, &[], &[], 0),
        now,
        now,
    );
    let ann_summary = ann_undated
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        ann_summary
            .detail
            .contains("Checked 1 tenured active person(s)")
            && ann_summary
                .detail
                .contains("0 current, 0 failed (0 never enrolled), 1 undecided, 0 exempt"),
        "Rule 3 dated+undated summary must sum to in_scope: {}",
        ann_summary.detail
    );
}

#[test]
fn all_nine_parameters_unset_matrix_across_all_three_rules() {
    let now = utc(2026, 3, 30);

    // Every parameter across all 3 rules MUST have default: None (no invented defaults).
    for rule_params in PARAMETERS {
        for param in rule_params.parameters {
            assert!(
                param.default.is_none(),
                "parameter {}/{} must have default: None",
                rule_params.rule_id,
                param.key
            );
        }
    }

    let joiner = person(
        "emp-j",
        "alice@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    let tenured = person(
        "emp-t",
        "veteran@example.test",
        Status::Active,
        Some(date(2024, 1, 1)),
    );
    let r_joiner = roster(utc(2026, 3, 29), true, vec![joiner]);
    let r_tenured = roster(utc(2026, 3, 29), true, vec![tenured]);
    let scr_on_time = screening_complete(vec![ScreeningRecord {
        work_email: Some("alice@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-1".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 10)),
    }]);
    let scr_late = screening_complete(vec![ScreeningRecord {
        work_email: Some("alice@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-2".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 15)),
    }]);
    let scr_rejected = screening_complete(vec![ScreeningRecord {
        work_email: Some("alice@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-3".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("adverse".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    }]);
    let scr_other = screening_complete(vec![ScreeningRecord {
        work_email: Some("other@example.test".to_owned()),
        candidate_id: None,
        person_id: None,
        record_id: Some("chk-o".to_owned()),
        status: ScreeningStatus::Completed,
        outcome_category: Some("clear".to_owned()),
        completed_on: Some(date(2026, 3, 9)),
    }]);
    let trn_day0 = training_complete(vec![TrainingImportRecord {
        work_email: "alice@example.test".to_owned(),
        record_id: Some("enr-0".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2026, 3, 10)),
    }]);
    let trn_day5 = training_complete(vec![TrainingImportRecord {
        work_email: "alice@example.test".to_owned(),
        record_id: Some("enr-5".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2026, 3, 15)),
    }]);
    let trn_past_due = training_complete(vec![TrainingImportRecord {
        work_email: "alice@example.test".to_owned(),
        record_id: Some("enr-pd".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::PastDue,
        completed_on: None,
    }]);
    let trn_other = training_complete(vec![TrainingImportRecord {
        work_email: "other@example.test".to_owned(),
        record_id: Some("enr-o".to_owned()),
        content_name: Some("Onboarding".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2026, 3, 10)),
    }]);
    let ann_current = training_complete(vec![TrainingImportRecord {
        work_email: "veteran@example.test".to_owned(),
        record_id: Some("enr-a1".to_owned()),
        content_name: Some("Annual".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2026, 1, 10)),
    }]);
    let ann_expired = training_complete(vec![TrainingImportRecord {
        work_email: "veteran@example.test".to_owned(),
        record_id: Some("enr-a2".to_owned()),
        content_name: Some("Annual".to_owned()),
        status: TrainingStatus::Completed,
        completed_on: Some(date(2024, 6, 1)),
    }]);

    // 1. All-unset defaults on all 3 rules block on their exact upfront required settings.
    let bg_all_unset = evaluate_background_check(
        "ws-412-23",
        Some(&r_joiner),
        &scr_on_time,
        &Settings::defaults(BACKGROUND_CHECK_PARAMS),
        now,
        now,
    );
    assert_eq!(bg_all_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        bg_all_unset.blocking_settings(),
        &[LOOKBACK_DAYS.key, MATCH_KEY.key]
    );
    assert_replays("ws-412-23", &bg_all_unset);

    let hire_all_unset = evaluate_training_on_hire(
        "ws-412-23",
        Some(&r_joiner),
        &trn_day0,
        &Settings::defaults(TRAINING_ON_HIRE_PARAMS),
        now,
        now,
    );
    assert_eq!(hire_all_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        hire_all_unset.blocking_settings(),
        &[LOOKBACK_DAYS.key, SELECTED_TRAINING_CONTENT.key]
    );
    assert_replays("ws-412-23", &hire_all_unset);

    let annual_all_unset = evaluate_training_annual(
        "ws-412-23",
        Some(&r_tenured),
        &ann_current,
        &[],
        &Settings::defaults(TRAINING_ANNUAL_PARAMS),
        now,
        now,
    );
    assert_eq!(annual_all_unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(
        annual_all_unset.blocking_settings(),
        &[RECURRENCE_DAYS.key, SELECTED_TRAINING_CONTENT.key]
    );
    assert_replays("ws-412-23", &annual_all_unset);

    // 2. Rule 1 per-parameter unset matrix (6 parameters: blocking & non-blocking).
    let bg_full = bg_settings(90, 5, &["clear"], &[], "work_email", 1);
    for (param_key, import, expected_outcome, expected_blocking) in [
        (
            LOOKBACK_DAYS.key,
            &scr_on_time,
            Outcome::InsufficientEvidence,
            vec![LOOKBACK_DAYS.key],
        ),
        (
            MATCH_KEY.key,
            &scr_on_time,
            Outcome::InsufficientEvidence,
            vec![MATCH_KEY.key],
        ),
        (
            START_DATE_TOLERANCE_DAYS.key,
            &scr_on_time,
            Outcome::Passed,
            vec![],
        ),
        (
            START_DATE_TOLERANCE_DAYS.key,
            &scr_late,
            Outcome::InsufficientEvidence,
            vec![START_DATE_TOLERANCE_DAYS.key],
        ),
        (
            ACCEPTED_OUTCOMES.key,
            &scr_on_time,
            Outcome::InsufficientEvidence,
            vec![ACCEPTED_OUTCOMES.key],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &scr_on_time,
            Outcome::Passed,
            vec![],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &scr_rejected,
            Outcome::InsufficientEvidence,
            vec![EXEMPT_ROLES_OR_COUNTRIES.key],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &scr_on_time,
            Outcome::Passed,
            vec![],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &scr_other,
            Outcome::InsufficientEvidence,
            vec![MAX_UNMATCHED_RECORDS.key],
        ),
    ] {
        let s = unset_setting(bg_full.clone(), param_key);
        let res = evaluate_background_check("ws-412-23", Some(&r_joiner), import, &s, now, now);
        assert_eq!(
            res.outcome(),
            expected_outcome,
            "Rule 1 unset {param_key} outcome mismatch"
        );
        assert_eq!(
            res.blocking_settings(),
            expected_blocking.as_slice(),
            "Rule 1 unset {param_key} blocking mismatch"
        );
        assert_replays("ws-412-23", &res);
    }
    // Non-blocking ACCEPTED_OUTCOMES unset when no joiner is completed (all outside lookback).
    let bg_acc_na = evaluate_background_check(
        "ws-412-23",
        Some(&r_tenured),
        &scr_on_time,
        &unset_setting(bg_full, ACCEPTED_OUTCOMES.key),
        now,
        now,
    );
    assert_eq!(bg_acc_na.outcome(), Outcome::NotApplicable);
    assert_replays("ws-412-23", &bg_acc_na);

    // 3. Rule 2 per-parameter unset matrix (5 parameters: blocking & non-blocking).
    let hire_full = hire_settings(90, 10, &[], &[], 1);
    for (param_key, import, expected_outcome, expected_blocking) in [
        (
            LOOKBACK_DAYS.key,
            &trn_day0,
            Outcome::InsufficientEvidence,
            vec![LOOKBACK_DAYS.key],
        ),
        (
            SELECTED_TRAINING_CONTENT.key,
            &trn_day0,
            Outcome::InsufficientEvidence,
            vec![SELECTED_TRAINING_CONTENT.key],
        ),
        (TRAINING_DUE_DAYS.key, &trn_day0, Outcome::Passed, vec![]),
        (
            TRAINING_DUE_DAYS.key,
            &trn_day5,
            Outcome::InsufficientEvidence,
            vec![TRAINING_DUE_DAYS.key],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &trn_day0,
            Outcome::Passed,
            vec![],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &trn_past_due,
            Outcome::InsufficientEvidence,
            vec![EXEMPT_ROLES_OR_COUNTRIES.key],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &trn_day0,
            Outcome::Passed,
            vec![],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &trn_other,
            Outcome::InsufficientEvidence,
            vec![MAX_UNMATCHED_RECORDS.key],
        ),
    ] {
        let s = unset_setting(hire_full.clone(), param_key);
        let res = evaluate_training_on_hire("ws-412-23", Some(&r_joiner), import, &s, now, now);
        assert_eq!(
            res.outcome(),
            expected_outcome,
            "Rule 2 unset {param_key} outcome mismatch"
        );
        assert_eq!(
            res.blocking_settings(),
            expected_blocking.as_slice(),
            "Rule 2 unset {param_key} blocking mismatch"
        );
        assert_replays("ws-412-23", &res);
    }

    // 4. Rule 3 per-parameter unset matrix (4 parameters: blocking & non-blocking).
    let annual_full = annual_settings(365, &[], &[], 1);
    for (param_key, import, expected_outcome, expected_blocking) in [
        (
            RECURRENCE_DAYS.key,
            &ann_current,
            Outcome::InsufficientEvidence,
            vec![RECURRENCE_DAYS.key],
        ),
        (
            SELECTED_TRAINING_CONTENT.key,
            &ann_current,
            Outcome::InsufficientEvidence,
            vec![SELECTED_TRAINING_CONTENT.key],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &ann_current,
            Outcome::Passed,
            vec![],
        ),
        (
            EXEMPT_ROLES_OR_COUNTRIES.key,
            &ann_expired,
            Outcome::InsufficientEvidence,
            vec![EXEMPT_ROLES_OR_COUNTRIES.key],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &ann_current,
            Outcome::Passed,
            vec![],
        ),
        (
            MAX_UNMATCHED_RECORDS.key,
            &trn_other,
            Outcome::InsufficientEvidence,
            vec![MAX_UNMATCHED_RECORDS.key],
        ),
    ] {
        let s = unset_setting(annual_full.clone(), param_key);
        let res =
            evaluate_training_annual("ws-412-23", Some(&r_tenured), import, &[], &s, now, now);
        assert_eq!(
            res.outcome(),
            expected_outcome,
            "Rule 3 unset {param_key} outcome mismatch"
        );
        assert_eq!(
            res.blocking_settings(),
            expected_blocking.as_slice(),
            "Rule 3 unset {param_key} blocking mismatch"
        );
        assert_replays("ws-412-23", &res);
    }
}

#[test]
fn screening_csv_rejects_duplicate_synonym_headers_and_binary_pdf_payloads() {
    // 1. Checkr-style CSV carrying both `result` and `adjudication` fails closed with
    //    DuplicateHeader instead of silently dropping adverse adjudication.
    let checkr_dual_outcome = b"work_email,report_id,status,result,adjudication,completed_at\n\
alice@example.test,rpt-1,completed,clear,adverse,2026-03-08T14:30:00Z\n";
    let err = parse_screening_csv(checkr_dual_outcome).unwrap_err();
    assert_eq!(err, ImportParseError::DuplicateHeader);
    let err_json = serde_json::to_string(&err).unwrap();
    assert!(!err_json.contains("adverse"), "{err_json}");
    assert!(!err_json.contains("alice@example.test"), "{err_json}");

    // 2. Duplicate identical `status` headers and other duplicate synonym slots fail closed.
    for csv in [
        b"work_email,status,status,completed_on\nalice@example.test,completed,pending,2026-03-08\n"
            .as_slice(),
        b"work_email,email,status\nalice@example.test,alice@example.test,completed\n".as_slice(),
        b"work_email,status,completed_on,completed_at\nalice@example.test,completed,2026-03-08,2026-03-09T10:00:00Z\n"
            .as_slice(),
    ] {
        assert_eq!(
            parse_screening_csv(csv).unwrap_err(),
            ImportParseError::DuplicateHeader
        );
    }

    // 3. Raw `%PDF-1.4` binary report bytes (non-UTF-8) and ASCII-only `%PDF-1.4` header both fail
    //    closed without echoing any payload bytes.
    let pdf_sentinel = "SECRET_PDF_BODY_CONTENT_558";
    let mut binary_pdf = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n(".to_vec();
    binary_pdf.extend_from_slice(pdf_sentinel.as_bytes());
    binary_pdf.extend_from_slice(b")\nendobj\n%%EOF\n");
    let binary_err = parse_screening_csv(&binary_pdf).unwrap_err();
    assert_eq!(binary_err, ImportParseError::InvalidUtf8);
    assert!(
        !serde_json::to_string(&binary_err)
            .unwrap()
            .contains(pdf_sentinel)
    );

    let ascii_pdf = format!("%PDF-1.4\n1 0 obj\n({pdf_sentinel})\nendobj\n%%EOF\n");
    let ascii_err = parse_screening_csv(ascii_pdf.as_bytes()).unwrap_err();
    assert_eq!(ascii_err, ImportParseError::MissingRequiredHeaders);
    assert!(
        !serde_json::to_string(&ascii_err)
            .unwrap()
            .contains(pdf_sentinel)
    );
}

#[test]
fn conflicting_hr_candidate_id_is_not_misreported_as_unmatched_import() {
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
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: Some("  cand-conflict-1  ".to_owned()),
                        screening: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: Some("cand-conflict-2".to_owned()),
                        screening: None,
                    },
                ],
            }],
        },
    };

    let screening_import = screening_complete(vec![
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-conflict-1".to_owned()),
            person_id: None,
            record_id: Some("chk-conflict-1".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 2, 25)),
        },
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-conflict-2".to_owned()),
            person_id: None,
            record_id: Some("chk-conflict-2".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 2, 26)),
        },
    ]);

    let inputs = RunInputs {
        roster: Some(roster_with_conflict),
        screening_import,
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let bg_cfg = bg_settings(90, 5, &["clear"], &[], "candidate_id", 0);
    let hire_cfg = hire_settings(90, 30, &[], &[], 0);
    let annual_cfg = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg_cfg,
        training_on_hire: &hire_cfg,
        training_annual: &annual_cfg,
    };

    let evaluated = evaluate_run("ws-conflict-cand", &inputs, run_settings, now, now);
    let bg = &evaluated.background_check;
    assert_eq!(bg.outcome(), Outcome::InsufficientEvidence);
    assert!(
        bg.observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    assert!(
        !bg.observations()
            .iter()
            .any(|o| o.key.starts_with("unmatched-screening-")),
        "conflicting HR candidate_id must not be misreported as unmatched screening import: {:?}",
        bg.observations()
    );
    let summary = bg
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        summary.detail.contains("0 unmatched screening record(s)"),
        "expected unmatched_import_count == 0 in summary: {}",
        summary.detail
    );

    // Offline replay agrees via both Receipt::replay() and portable::verify_judged.
    let receipt = Receipt::from_evaluated(
        "ws-conflict-cand",
        now,
        now,
        inputs,
        run_settings,
        &evaluated,
    );
    let replayed = receipt.replay();
    assert_eq!(
        replayed.background_check.outcome(),
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        portable::export("ws-conflict-cand", &replayed.background_check)
            .unwrap()
            .check_id,
        portable::export("ws-conflict-cand", bg).unwrap().check_id
    );
    let bundle = assert_replays("ws-conflict-cand", bg);
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let bundle_digest = format!("sha256:{}", sha256_hex(&bundle_bytes));
    let verified =
        portable::verify_judged(bundle_bytes.as_slice(), &bundle_digest, RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);
}

#[test]
fn confirmed_late_completed_screening_fails_even_when_accepted_outcomes_unset() {
    let now = utc(2026, 3, 25);
    let start_date = date(2026, 3, 10);
    let r = roster(
        utc(2026, 3, 24),
        true,
        vec![person(
            "emp-late",
            "alice@example.test",
            Status::Active,
            Some(start_date),
        )],
    );
    // All settings configured except `accepted_outcomes` (explicitly unset).
    let settings = unset_setting(
        bg_settings(90, 5, &["clear"], &[], "work_email", 0),
        ACCEPTED_OUTCOMES.key,
    );
    let hire_cfg = hire_settings(90, 30, &[], &[], 0);
    let annual_cfg = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &settings,
        training_on_hire: &hire_cfg,
        training_annual: &annual_cfg,
    };

    // Case 1: Late completion (`start_date + 6 days > 5`-day tolerance) MUST fail immediately even
    // while `accepted_outcomes` is unset.
    let late_inputs = RunInputs {
        roster: Some(r.clone()),
        screening_import: screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-late-unset".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 16)),
        }]),
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let evaluated = evaluate_run("ws-late-unset", &late_inputs, run_settings, now, now);
    let late = &evaluated.background_check;
    assert_eq!(late.outcome(), Outcome::Failed);
    assert_eq!(late.collection().coverage.state(), CoverageState::Complete);
    assert!(
        late.blocking_settings().is_empty(),
        "confirmed late screening must not report blocking settings: {:?}",
        late.blocking_settings()
    );
    let summary = late
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        summary.detail.contains("Checked 1 joiner(s)")
            && summary
                .detail
                .contains("0 passed, 1 failed, 0 unmatched joiner(s), 0 undecided, 0 exempt"),
        "late summary must reconcile failed == 1 to in_scope == 1: {}",
        summary.detail
    );
    let joiner_obs = late
        .observations()
        .iter()
        .find(|o| o.key == "joiner-0")
        .unwrap();
    assert!(
        joiner_obs.label.to_ascii_lowercase().contains("late"),
        "expected late failure observation label: {}",
        joiner_obs.label
    );
    assert!(
        joiner_obs.detail.contains("2026-03-16")
            && joiner_obs.detail.contains("2026-03-10")
            && joiner_obs.detail.contains("6 days")
            && joiner_obs.detail.contains("5-day tolerance"),
        "expected late failure observation detail: {}",
        joiner_obs.detail
    );

    // Offline replay agrees via both Receipt::replay() and portable::verify_judged.
    let receipt = Receipt::from_evaluated(
        "ws-late-unset",
        now,
        now,
        late_inputs,
        run_settings,
        &evaluated,
    );
    let replayed = receipt.replay();
    assert_eq!(replayed.background_check.outcome(), Outcome::Failed);
    assert_eq!(
        portable::export("ws-late-unset", &replayed.background_check)
            .unwrap()
            .check_id,
        portable::export("ws-late-unset", late).unwrap().check_id
    );
    let bundle = assert_replays("ws-late-unset", late);
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let bundle_digest = format!("sha256:{}", sha256_hex(&bundle_bytes));
    let verified =
        portable::verify_judged(bundle_bytes.as_slice(), &bundle_digest, RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);

    // Case 2 (control): On-time completion (`start_date + 2 days <= 5`) with `accepted_outcomes`
    // unset still fails closed on `accepted_outcomes`.
    let on_time = evaluate_background_check(
        "ws-late-unset",
        Some(&r),
        &screening_complete(vec![ScreeningRecord {
            work_email: Some("alice@example.test".to_owned()),
            candidate_id: None,
            person_id: None,
            record_id: Some("chk-ontime-unset".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 12)),
        }]),
        &settings,
        now,
        now,
    );
    assert_eq!(on_time.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(on_time.blocking_settings(), &[ACCEPTED_OUTCOMES.key]);
    assert_replays("ws-late-unset", &on_time);
}

#[test]
fn composed_candidate_id_conflict_is_not_misreported_as_unmatched_import() {
    let now = utc(2026, 3, 30);
    let bamboo_as_of = utc(2026, 3, 29);
    let deel_as_of = utc(2026, 3, 28);

    // 1. Active joiner agreeing on status/start_date but disagreeing on candidate_id
    //    (stays in `roster.people` with `person.candidate_id == None`, IDs only in `sources`).
    let mut b_cand = person(
        "b-cand",
        "cand@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    b_cand.candidate_id = Some("  cand-A  ".to_owned());
    let mut d_cand = b_cand.clone();
    d_cand.id = "d-cand".to_owned();
    d_cand.candidate_id = Some("cand-B".to_owned());

    // 2. Tenured composed person outside the joiner lookback with disagreeing candidate_ids.
    let mut b_tenured = person(
        "b-tenured",
        "tenured@example.test",
        Status::Active,
        Some(date(2024, 1, 15)),
    );
    b_tenured.candidate_id = Some("cand-tenured-a".to_owned());
    let mut d_tenured = b_tenured.clone();
    d_tenured.id = "d-tenured".to_owned();
    d_tenured.candidate_id = Some("cand-tenured-b".to_owned());

    // 3. Active rehire whose candidate_id exists only on a prior Leaver source: must NOT match
    //    the stale Leaver candidate_id, yet its historical screening row must not be unmatched.
    let mut b_rehire = person(
        "b-rehire",
        "rehire@example.test",
        Status::Active,
        Some(date(2026, 3, 12)),
    );
    b_rehire.candidate_id = None;
    let mut d_rehire = person(
        "d-rehire",
        "rehire@example.test",
        Status::Leaver,
        Some(date(2024, 1, 1)),
    );
    d_rehire.end_date = Some(date(2025, 6, 1));
    d_rehire.candidate_id = Some("cand-prior-leaver".to_owned());

    // 4. Composed joiner whose sources agree on candidate_id (with whitespace variance): per-person
    //    deduplication must keep hr_key_counts == 1 so the joiner passes without self-collision.
    let mut b_agree = person(
        "b-agree",
        "agree@example.test",
        Status::Active,
        Some(date(2026, 3, 11)),
    );
    b_agree.candidate_id = Some("  cand-agree  ".to_owned());
    let mut d_agree = b_agree.clone();
    d_agree.id = "d-agree".to_owned();
    d_agree.candidate_id = Some("cand-agree".to_owned());

    let composed_roster = compose_two(
        bamboo_as_of,
        vec![b_cand, b_tenured, b_rehire, b_agree.clone()],
        deel_as_of,
        vec![d_cand, d_tenured, d_rehire, d_agree.clone()],
    );
    assert!(composed_roster.roster.conflicts.is_empty());

    let screening_import = screening_complete(vec![
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-A".to_owned()),
            person_id: None,
            record_id: Some("chk-a".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        },
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-B".to_owned()),
            person_id: None,
            record_id: Some("chk-b".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 9)),
        },
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-tenured-a".to_owned()),
            person_id: None,
            record_id: Some("chk-tenured".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2024, 1, 10)),
        },
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-prior-leaver".to_owned()),
            person_id: None,
            record_id: Some("chk-prior".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2023, 12, 20)),
        },
        ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-agree".to_owned()),
            person_id: None,
            record_id: Some("chk-agree".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 10)),
        },
    ]);

    let inputs = RunInputs {
        roster: Some(composed_roster),
        screening_import,
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let bg_cfg = bg_settings(90, 5, &["clear"], &[], "candidate_id", 0);
    let hire_cfg = hire_settings(90, 30, &[], &[], 0);
    let annual_cfg = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg_cfg,
        training_on_hire: &hire_cfg,
        training_annual: &annual_cfg,
    };

    let evaluated = evaluate_run("ws-composed-cand", &inputs, run_settings, now, now);
    let bg = &evaluated.background_check;
    assert_eq!(bg.outcome(), Outcome::InsufficientEvidence);
    assert!(bg.observations().iter().any(|o| {
        o.label == "Joiner HR field conflict (candidate_id)"
            && o.detail.contains("bamboohr:b-cand")
            && o.detail.contains("BambooHR and Deel")
    }));
    assert!(bg.observations().iter().any(|o| {
        o.label == "Joiner missing match key" && o.detail.contains("bamboohr:b-rehire")
    }));
    assert!(bg.observations().iter().any(|o| {
        o.label == "Joiner screening completed on time" && o.detail.contains("bamboohr:b-agree")
    }));
    assert!(
        !bg.observations()
            .iter()
            .any(|o| o.key.starts_with("unmatched-screening-")),
        "composed per-source candidate_ids must not be misreported as unmatched imports: {:?}",
        bg.observations()
    );
    let summary = bg
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        summary.detail.contains(
            "1 passed, 0 failed, 0 unmatched joiner(s), 2 undecided, 0 exempt, 0 HR conflict(s), 0 unmatched screening record(s)"
        ),
        "unexpected summary detail: {}",
        summary.detail
    );

    let receipt = Receipt::from_evaluated(
        "ws-composed-cand",
        now,
        now,
        inputs,
        run_settings,
        &evaluated,
    );
    let replayed = receipt.replay();
    assert_eq!(
        replayed.background_check.outcome(),
        Outcome::InsufficientEvidence
    );
    let bundle = assert_replays("ws-composed-cand", bg);
    let bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let bundle_digest = format!("sha256:{}", sha256_hex(&bundle_bytes));
    let verified =
        portable::verify_judged(bundle_bytes.as_slice(), &bundle_digest, RULES, &JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::InsufficientEvidence);

    // Control: agreeing composed joiner alone passes cleanly (no self-collision).
    let agree_only = compose_two(bamboo_as_of, vec![b_agree], deel_as_of, vec![d_agree]);
    let passed = evaluate_background_check(
        "ws-composed-cand",
        Some(&agree_only),
        &screening_complete(vec![ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-agree".to_owned()),
            person_id: None,
            record_id: Some("chk-agree-only".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("clear".to_owned()),
            completed_on: Some(date(2026, 3, 10)),
        }]),
        &bg_cfg,
        now,
        now,
    );
    assert_eq!(passed.outcome(), Outcome::Passed);
    assert_replays("ws-composed-cand", &passed);
}

#[test]
fn conflicting_hr_candidate_id_collision_with_other_joiner_fails_closed_as_ambiguous() {
    let now = utc(2026, 3, 30);
    let bamboo_as_of = utc(2026, 3, 29);
    let deel_as_of = utc(2026, 3, 28);
    let bg_cfg = bg_settings(90, 5, &["clear"], &[], "candidate_id", 0);
    let hire_cfg = hire_settings(90, 30, &[], &[], 0);
    let annual_cfg = annual_settings(365, &[], &[], 0);
    let run_settings = RunSettings {
        background_check: &bg_cfg,
        training_on_hire: &hire_cfg,
        training_annual: &annual_cfg,
    };

    // Case 1: Second joiner shares `cand-A` with a composed `FieldConflictKind::CandidateId`
    // person in `roster.people`. Even when the `cand-A` screening row is late and adverse, the
    // second joiner must fail closed as `Joiner match ambiguous` instead of attributing it and
    // forcing a false `Outcome::Failed`.
    let mut b_cand = person(
        "b-cand",
        "cand@example.test",
        Status::Active,
        Some(date(2026, 3, 10)),
    );
    b_cand.candidate_id = Some("cand-A".to_owned());
    let mut d_cand = b_cand.clone();
    d_cand.id = "d-cand".to_owned();
    d_cand.candidate_id = Some("cand-B".to_owned());

    let mut b_other = person(
        "b-other",
        "other@example.test",
        Status::Active,
        Some(date(2026, 3, 11)),
    );
    b_other.candidate_id = Some("cand-A".to_owned());

    let composed_collision = compose_two(
        bamboo_as_of,
        vec![b_cand, b_other],
        deel_as_of,
        vec![d_cand],
    );
    let composed_inputs = RunInputs {
        roster: Some(composed_collision),
        screening_import: screening_complete(vec![ScreeningRecord {
            work_email: None,
            candidate_id: Some("cand-A".to_owned()),
            person_id: None,
            record_id: Some("chk-collision-composed".to_owned()),
            status: ScreeningStatus::Completed,
            outcome_category: Some("adverse".to_owned()),
            completed_on: Some(date(2026, 3, 25)),
        }]),
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let evaluated_composed =
        evaluate_run("ws-cand-coll-1", &composed_inputs, run_settings, now, now);
    let bg_composed = &evaluated_composed.background_check;
    assert_eq!(bg_composed.outcome(), Outcome::InsufficientEvidence);
    assert!(bg_composed.observations().iter().any(|o| {
        o.label == "Joiner HR field conflict (candidate_id)" && o.detail.contains("bamboohr:b-cand")
    }));
    assert!(
        bg_composed.observations().iter().any(|o| {
            o.label == "Joiner match ambiguous"
                && o.detail.contains("bamboohr:b-other")
                && o.detail.contains("shares match key 'cand-A'")
        }),
        "second joiner sharing composed conflicting candidate_id must be ambiguous: {:?}",
        bg_composed.observations()
    );
    assert!(
        !bg_composed
            .observations()
            .iter()
            .any(|o| o.key.starts_with("unmatched-screening-"))
    );
    let summary_composed = bg_composed
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        summary_composed.detail.contains(
            "0 passed, 0 failed, 0 unmatched joiner(s), 2 undecided, 0 exempt, 0 HR conflict(s), 0 unmatched screening record(s)"
        ),
        "unexpected composed collision summary: {}",
        summary_composed.detail
    );
    let receipt_composed = Receipt::from_evaluated(
        "ws-cand-coll-1",
        now,
        now,
        composed_inputs,
        run_settings,
        &evaluated_composed,
    );
    assert_eq!(
        receipt_composed.replay().background_check.outcome(),
        Outcome::InsufficientEvidence
    );
    let bundle_composed = assert_replays("ws-cand-coll-1", bg_composed);
    let bundle_composed_bytes = serde_json::to_vec(&bundle_composed).unwrap();
    let bundle_composed_digest = format!("sha256:{}", sha256_hex(&bundle_composed_bytes));
    let verified_composed = portable::verify_judged(
        bundle_composed_bytes.as_slice(),
        &bundle_composed_digest,
        RULES,
        &JUDGES,
    )
    .unwrap();
    assert_eq!(verified_composed.outcome, Outcome::InsufficientEvidence);

    // Case 2: Joiner in `roster.people` shares `cand-shared` with an entry in
    // `recorded.roster.conflicts`. Must fail closed as `Joiner match ambiguous` even when the
    // screening row is late and adverse.
    let mut other_joiner = person(
        "emp-other",
        "other@example.test",
        Status::Active,
        Some(date(2026, 3, 11)),
    );
    other_joiner.candidate_id = Some("cand-shared".to_owned());

    let conflict_collision = RecordedRoster {
        provider: Provider::Bamboohr,
        roster: Roster {
            as_of: bamboo_as_of,
            complete: true,
            people: vec![other_joiner],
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
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: Some("  cand-shared  ".to_owned()),
                        screening: None,
                    },
                    PersonSource {
                        provider: Provider::Deel,
                        person_id: "d-1".to_owned(),
                        status: Status::Active,
                        source_status: "active".to_owned(),
                        start_date: Some(date(2026, 3, 5)),
                        end_date: None,
                        department: None,
                        title: None,
                        country: None,
                        candidate_id: Some("cand-other".to_owned()),
                        screening: None,
                    },
                ],
            }],
        },
    };
    let conflict_inputs = RunInputs {
        roster: Some(conflict_collision),
        screening_import: screening_complete(vec![
            ScreeningRecord {
                work_email: None,
                candidate_id: Some("cand-shared".to_owned()),
                person_id: None,
                record_id: Some("chk-collision-conflict".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("adverse".to_owned()),
                completed_on: Some(date(2026, 3, 25)),
            },
            ScreeningRecord {
                work_email: None,
                candidate_id: Some("cand-other".to_owned()),
                person_id: None,
                record_id: Some("chk-conflict-other".to_owned()),
                status: ScreeningStatus::Completed,
                outcome_category: Some("clear".to_owned()),
                completed_on: Some(date(2026, 3, 4)),
            },
        ]),
        training_import: ImportState::Missing,
        api_training_snapshots: Vec::new(),
    };
    let evaluated_conflict =
        evaluate_run("ws-cand-coll-2", &conflict_inputs, run_settings, now, now);
    let bg_conflict = &evaluated_conflict.background_check;
    assert_eq!(bg_conflict.outcome(), Outcome::InsufficientEvidence);
    assert!(
        bg_conflict
            .observations()
            .iter()
            .any(|o| o.key == "hr-roster-conflict-0")
    );
    assert!(
        bg_conflict.observations().iter().any(|o| {
            o.label == "Joiner match ambiguous"
                && o.detail.contains("emp-other")
                && o.detail.contains("shares match key 'cand-shared'")
        }),
        "joiner sharing roster.conflicts candidate_id must be ambiguous: {:?}",
        bg_conflict.observations()
    );
    assert!(
        !bg_conflict
            .observations()
            .iter()
            .any(|o| o.key.starts_with("unmatched-screening-"))
    );
    let summary_conflict = bg_conflict
        .observations()
        .iter()
        .find(|o| o.key == "summary")
        .unwrap();
    assert!(
        summary_conflict.detail.contains(
            "0 passed, 0 failed, 0 unmatched joiner(s), 1 undecided, 0 exempt, 1 HR conflict(s), 0 unmatched screening record(s)"
        ),
        "unexpected conflict collision summary: {}",
        summary_conflict.detail
    );
    let receipt_conflict = Receipt::from_evaluated(
        "ws-cand-coll-2",
        now,
        now,
        conflict_inputs,
        run_settings,
        &evaluated_conflict,
    );
    assert_eq!(
        receipt_conflict.replay().background_check.outcome(),
        Outcome::InsufficientEvidence
    );
    let bundle_conflict = assert_replays("ws-cand-coll-2", bg_conflict);
    let bundle_conflict_bytes = serde_json::to_vec(&bundle_conflict).unwrap();
    let bundle_conflict_digest = format!("sha256:{}", sha256_hex(&bundle_conflict_bytes));
    let verified_conflict = portable::verify_judged(
        bundle_conflict_bytes.as_slice(),
        &bundle_conflict_digest,
        RULES,
        &JUDGES,
    )
    .unwrap();
    assert_eq!(verified_conflict.outcome, Outcome::InsufficientEvidence);
}
