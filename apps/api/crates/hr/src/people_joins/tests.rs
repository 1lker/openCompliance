use chrono::{DateTime, NaiveDate, TimeZone, Utc};

use super::{
    parser::{ImportParseError, parse_screening_csv, parse_training_csv},
    rules::{
        ACCEPTED_OUTCOMES, BACKGROUND_CHECK_PARAMS, EXEMPT_ROLES_OR_COUNTRIES, ImportState,
        LOOKBACK_DAYS, MATCH_KEY, MAX_UNMATCHED_RECORDS, RECURRENCE_DAYS, Receipt, RecordedRoster,
        RunInputs, RunSettings, SELECTED_TRAINING_CONTENT, START_DATE_TOLERANCE_DAYS,
        TRAINING_ANNUAL_PARAMS, TRAINING_DUE_DAYS, TRAINING_ON_HIRE_PARAMS, evaluate_run,
    },
};
use crate::{
    connector_contract::{
        Provider,
        portable::{self},
    },
    hr_roster::{Person, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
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
