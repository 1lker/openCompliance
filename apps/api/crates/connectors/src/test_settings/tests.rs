use chrono::{TimeDelta, Utc};
use serde_json::json;

use super::*;
use crate::connector_contract::{
    CheckResult, Collection, CollectionRun, Coverage, Outcome, Provider, RuleIdentity, Target,
    portable::{Bundle, FORMAT, Judge, Judged},
};

fn repository(name: &str) -> bool {
    name.split_once('/')
        .is_some_and(|(owner, repo)| !owner.is_empty() && !repo.is_empty())
}

const DAYS: Parameter = Parameter {
    key: "days",
    label: "Remediation time",
    description: "Days an alert may stay open.",
    kind: Kind::Days,
    default: None,
    valid_name: any_name,
    name_hint: "",
    ignore_case: false,
};

const REPOSITORIES: Parameter = Parameter {
    key: "repositories",
    label: "Approved public repositories",
    description: "Repositories that may be public.",
    kind: Kind::Names,
    default: None,
    valid_name: repository,
    name_hint: "owner/name",
    ignore_case: false,
};

const RANGE: Parameter = Parameter {
    key: "range",
    label: "Allowed",
    description: "The fewest and the most.",
    kind: Kind::Range,
    default: Some(Sourced {
        value: Fixed::Range(2, 8),
        source: "A published baseline",
        version: "v1",
    }),
    valid_name: any_name,
    name_hint: "",
    ignore_case: false,
};

#[test]
fn unset_none_operator_and_default_are_four_different_states() {
    let defaults = Settings::defaults(&[DAYS, REPOSITORIES, RANGE]);
    assert_eq!(defaults.get("days").unwrap().state, State::Unset);
    assert_eq!(defaults.days("days"), None);
    assert_eq!(defaults.names("repositories"), None);
    assert_eq!(
        defaults.get("range").unwrap().state,
        State::Default {
            value: Value::Range { min: 2, max: 8 },
            source: "A published baseline".into(),
            version: "v1".into(),
        }
    );
    assert_eq!(defaults.range("range"), Some((2, 8)));
    let set = defaults
        .clone()
        .with("repositories", Value::Names { names: vec![] })
        .with("days", Value::Days { days: 30 })
        .with("range", Value::Range { min: 1, max: 3 });
    assert_eq!(set.get("repositories").unwrap().state, State::None);
    assert_eq!(set.names("repositories"), Some(Vec::new()));
    assert_eq!(set.days("days"), Some(30));
    assert_eq!(set.range("range"), Some((1, 3)));
    assert_eq!(
        serde_json::to_value(set.get("days").unwrap()).unwrap(),
        json!({"key": "days", "label": "Remediation time", "state": "operator",
               "value": {"kind": "days", "days": 30}})
    );
    assert_eq!(
        setting_text(defaults.get("range").unwrap()),
        "2 to 8, default (A published baseline, v1)"
    );
    assert_eq!(
        setting_text(set.get("repositories").unwrap()),
        "none, set by operator"
    );
    assert_eq!(setting_text(defaults.get("days").unwrap()), "not set");
}

const RULE: RuleIdentity = RuleIdentity {
    id: "example.alerts-within-time",
    version: "example.alerts-within-time@1",
    provider: Provider::Github,
    permissions: &["example:read"],
    check_prefix: "example-alerts",
    record_addressed: true,
    title: "Alerts resolved in time",
    statement: "No alert is open longer than the operator's remediation time.",
};

/// Fails when an alert is older than the recorded days; waits for the setting while it is unset.
fn judge(judged: &Judged<'_>) -> Option<Outcome> {
    let age = judged.judged.get("oldestDays")?.as_u64()?;
    Some(match judged.settings.days("days") {
        None => Outcome::InsufficientEvidence,
        Some(days) if age > u64::from(days) => Outcome::Failed,
        Some(_) => Outcome::Passed,
    })
}

const JUDGES: [Judge; 1] = [Judge {
    rule_id: RULE.id,
    rule_version: RULE.version,
    judge,
}];

fn result(
    evaluated: Outcome,
    settings: Settings,
    judged: Option<serde_json::Value>,
) -> CheckResult {
    let now = Utc::now();
    let result = CheckResult::new(
        Collection {
            rule: RULE,
            target: Target {
                id: "1".into(),
                name: "octo".into(),
            },
            run: CollectionRun {
                requested_scope: vec!["1".into()],
                window_from: None,
                as_of: now,
                collector_version: "example@1",
                started_at: now - TimeDelta::seconds(1),
                finished_at: now,
            },
            coverage: Coverage::complete(),
        },
        evaluated,
        Vec::new(),
        "Example".into(),
    )
    .with_settings(settings);
    match judged {
        Some(judged) => result.with_judged(judged),
        None => result,
    }
}

fn bundle(result: &CheckResult) -> Bundle {
    Bundle {
        format: FORMAT.into(),
        workspace_id: "northwind".into(),
        check_id: result.check_id().unwrap(),
        record: result.document().unwrap(),
    }
}

#[test]
fn replay_judges_again_with_the_recorded_settings_never_other_ones() {
    let thirty = Settings::defaults(&[DAYS]).with("days", Value::Days { days: 30 });
    let failed = result(
        Outcome::Failed,
        Settings::defaults(&[DAYS]).with("days", Value::Days { days: 7 }),
        Some(json!({"oldestDays": 10})),
    );
    let verified = bundle(&failed).replay_judged([RULE], &JUDGES).unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);
    assert_eq!(verified.settings[0].key, "days");
    // Each value is also an observation of the record, with where it comes from.
    assert_eq!(failed.observations()[0].key, "setting-days");
    assert_eq!(failed.observations()[0].detail, "7 days, set by operator");

    // The same inputs judged with 30 days pass; a record claiming failure with them does not
    // replay.
    let contradicted = result(
        Outcome::Failed,
        thirty.clone(),
        Some(json!({"oldestDays": 10})),
    );
    assert!(
        bundle(&contradicted)
            .replay_judged([RULE], &JUDGES)
            .is_err()
    );
    let passed = result(Outcome::Passed, thirty, Some(json!({"oldestDays": 10})));
    assert_eq!(
        bundle(&passed)
            .replay_judged([RULE], &JUDGES)
            .unwrap()
            .outcome,
        Outcome::Passed
    );

    // Unset waits for the setting.
    let unset = result(
        Outcome::InsufficientEvidence,
        Settings::defaults(&[DAYS]),
        Some(json!({"oldestDays": 10})),
    );
    assert_eq!(
        bundle(&unset)
            .replay_judged([RULE], &JUDGES)
            .unwrap()
            .outcome,
        Outcome::InsufficientEvidence
    );

    // A recorded value changed after the run no longer addresses the check.
    let mut tampered = bundle(&failed);
    tampered.record["settings"][0]["value"]["days"] = json!(30);
    assert!(tampered.replay_judged([RULE], &JUDGES).is_err());

    // A judged rule's record without its inputs, or inputs no judge reads, do not replay.
    let bare = result(Outcome::Failed, Settings::defaults(&[DAYS]), None);
    assert!(bundle(&bare).replay_judged([RULE], &JUDGES).is_err());
    assert!(bundle(&failed).replay([RULE]).is_err());

    // Nor do settings no judge reads: a record of a rule replay does not judge carries none.
    let unjudged = result(
        Outcome::Failed,
        Settings::defaults(&[DAYS]).with("days", Value::Days { days: 7 }),
        None,
    );
    assert!(bundle(&unjudged).replay([RULE]).is_err());
    let plain = result(Outcome::Failed, Settings::default(), None);
    assert_eq!(
        bundle(&plain).replay([RULE]).unwrap().outcome,
        Outcome::Failed
    );
}

#[test]
fn an_operator_value_conforms_only_in_the_one_form_a_change_stores_it_and_under_its_own_label() {
    let folded = Parameter {
        key: "folded",
        ignore_case: true,
        ..REPOSITORIES
    };
    let label = Parameter {
        key: "label",
        label: "Security label",
        kind: Kind::Label,
        ..DAYS
    };
    let parameters = [REPOSITORIES, folded, label];
    let set = Settings::defaults(&parameters)
        .with(
            "repositories",
            Value::Names {
                names: vec!["octo/a".into(), "octo/b".into()],
            },
        )
        .with(
            "folded",
            Value::Names {
                names: vec!["octo/app".into()],
            },
        )
        .with(
            "label",
            Value::Label {
                label: "security".into(),
            },
        );
    assert!(set.conforms(&parameters));
    let names = |names: &[&str]| State::Operator {
        value: Value::Names {
            names: names.iter().map(|name| (*name).to_owned()).collect(),
        },
    };
    for (key, state) in [
        // Each is a value the parameter accepts, but not in the form a change stores it.
        ("repositories", names(&["octo/a ", "octo/b"])),
        ("repositories", names(&["\nocto/a\r", "octo/b"])),
        ("repositories", names(&["octo/a", "octo/a", "octo/b"])),
        ("repositories", names(&["octo/b", "octo/a"])),
        ("folded", names(&["Octo/App"])),
        (
            "label",
            State::Operator {
                value: Value::Label {
                    label: " security ".into(),
                },
            },
        ),
    ] {
        let shown = format!("{key} {state:?}");
        let mut settings = set.clone().into_vec();
        let setting = settings
            .iter_mut()
            .find(|setting| setting.key == key)
            .unwrap();
        assert!(
            parameters
                .iter()
                .find(|parameter| parameter.key == key)
                .unwrap()
                .accepts(state.value().as_ref().unwrap()),
            "{shown}"
        );
        setting.state = state;
        assert!(!Settings::new(settings).conforms(&parameters), "{shown}");
    }
    // A value recorded under another parameter's label does not conform either.
    let mut settings = set.into_vec();
    settings[0].label = "Security label".into();
    assert!(!Settings::new(settings).conforms(&parameters));
}

const COUNT: Parameter = Parameter {
    key: "count",
    label: "Computers without serial allowed",
    description: "Maximum non-negative count allowed.",
    kind: Kind::Count,
    default: None,
    valid_name: any_name,
    name_hint: "",
    ignore_case: false,
};

#[test]
fn count_kind_accepts_zero_and_positive_rejects_negative_and_replays() {
    assert!(COUNT.accepts(&Value::Count { count: 0 }));
    assert!(COUNT.accepts(&Value::Count { count: 42 }));
    assert!(!COUNT.accepts(&Value::Days { days: 0 }));
    assert!(!COUNT.accepts(&Value::Range { min: 0, max: 1 }));
    assert!(!COUNT.accepts(&Value::Names { names: vec![] }));
    assert!(!COUNT.accepts(&Value::Label { label: "0".into() }));

    // Negative and fractional counts are rejected at deserialization.
    assert!(serde_json::from_value::<Value>(json!({"kind": "count", "count": -1})).is_err());
    assert!(serde_json::from_value::<Value>(json!({"kind": "count", "count": 1.5})).is_err());
    assert!(
        serde_json::from_value::<Change>(json!({
            "state": "operator",
            "value": {"kind": "count", "count": -1}
        }))
        .is_err()
    );
    assert_eq!(
        serde_json::from_value::<Value>(json!({"kind": "count", "count": 0})).unwrap(),
        Value::Count { count: 0 }
    );
    assert_eq!(
        serde_json::from_value::<Value>(json!({"kind": "count", "count": 5})).unwrap(),
        Value::Count { count: 5 }
    );

    let defaults = Settings::defaults(&[COUNT]);
    assert!(defaults.conforms(&[COUNT]));
    assert_eq!(defaults.get("count").unwrap().state, State::Unset);
    assert_eq!(defaults.count("count"), None);
    assert_eq!(setting_text(defaults.get("count").unwrap()), "not set");

    let zero = defaults.clone().with("count", Value::Count { count: 0 });
    assert!(zero.conforms(&[COUNT]));
    assert_eq!(zero.count("count"), Some(0));
    assert_eq!(
        setting_text(zero.get("count").unwrap()),
        "0, set by operator"
    );
    assert_eq!(
        serde_json::to_value(zero.get("count").unwrap()).unwrap(),
        json!({
            "key": "count",
            "label": "Computers without serial allowed",
            "state": "operator",
            "value": {"kind": "count", "count": 0}
        })
    );

    let positive = defaults.clone().with("count", Value::Count { count: 3 });
    assert!(positive.conforms(&[COUNT]));
    assert_eq!(positive.count("count"), Some(3));
    assert_eq!(
        setting_text(positive.get("count").unwrap()),
        "3, set by operator"
    );

    // State::None and wrong value kinds never conform for Kind::Count.
    for invalid_state in [
        State::None,
        State::Operator {
            value: Value::Range { min: 0, max: 3 },
        },
        State::Default {
            value: Value::Count { count: 0 },
            source: "None".into(),
            version: "v1".into(),
        },
    ] {
        let mut bad = zero.clone().into_vec();
        bad[0].state = invalid_state;
        assert!(!Settings::new(bad).conforms(&[COUNT]));
    }

    // Offline replay judges with the recorded count setting.
    fn count_judge(judged: &Judged<'_>) -> Option<Outcome> {
        let observed = u32::try_from(judged.judged.get("observed")?.as_u64()?).ok()?;
        Some(match judged.settings.count("count") {
            None => Outcome::InsufficientEvidence,
            Some(limit) if observed > limit => Outcome::Failed,
            Some(_) => Outcome::Passed,
        })
    }
    let judges = [Judge {
        rule_id: RULE.id,
        rule_version: RULE.version,
        judge: count_judge,
    }];
    let over = result(Outcome::Failed, zero, Some(json!({"observed": 1})));
    assert_eq!(
        bundle(&over)
            .replay_judged([RULE], &judges)
            .unwrap()
            .outcome,
        Outcome::Failed
    );
    let within = result(Outcome::Passed, positive, Some(json!({"observed": 1})));
    assert_eq!(
        bundle(&within)
            .replay_judged([RULE], &judges)
            .unwrap()
            .outcome,
        Outcome::Passed
    );
}

#[test]
fn vendor_documented_range_bounds_reject_out_of_range_values() {
    let ado_min = Parameter {
        key: "minimum_approver_count",
        default: None,
        ..RANGE
    };
    assert!(!ado_min.accepts(&Value::Range { min: 0, max: 2 }));
    assert!(!ado_min.accepts(&Value::Range { min: 0, max: 0 }));
    assert!(ado_min.accepts(&Value::Range { min: 1, max: 1 }));
    assert!(ado_min.accepts(&Value::Range { min: 2, max: 500 }));
    assert!(!ado_min.accepts(&Value::Range { min: 3, max: 2 }));

    let gl_req = Parameter {
        key: "required_approvals",
        default: None,
        ..RANGE
    };
    assert!(!gl_req.accepts(&Value::Range { min: 0, max: 0 }));
    assert!(!gl_req.accepts(&Value::Range { min: 0, max: 2 }));
    assert!(gl_req.accepts(&Value::Range { min: 1, max: 1 }));
    assert!(gl_req.accepts(&Value::Range { min: 1, max: 100 }));
    assert!(!gl_req.accepts(&Value::Range { min: 1, max: 101 }));
}

const BOUNDED_JOB_AGE: Parameter = Parameter {
    key: "backup_max_job_age_days",
    label: "Maximum backup job age",
    description: "Maximum days since a completed backup job.",
    kind: Kind::Days,
    default: None,
    valid_name: valid_days_in_range::<1, 30>,
    name_hint: "1 to 30 days",
    ignore_case: false,
};

const BOUNDED_SOFT_DELETE: Parameter = Parameter {
    key: "backup_soft_delete_min_days",
    label: "Minimum soft-delete retention",
    description: "Minimum soft-delete retention period in days.",
    kind: Kind::Days,
    default: None,
    valid_name: valid_days_in_range::<14, 180>,
    name_hint: "14 to 180 days",
    ignore_case: false,
};

const POSITIVE_DAYS: Parameter = Parameter {
    key: "restore_test_interval_days",
    label: "Restore test interval",
    description: "Maximum days between restore tests.",
    kind: Kind::Days,
    default: None,
    valid_name: valid_positive_days,
    name_hint: "whole number of days (>= 1)",
    ignore_case: false,
};

#[test]
fn days_parameters_enforce_provider_bounds_while_preserving_any_name() {
    // Existing Kind::Days parameters using any_name still accept the full u16 range.
    assert!(DAYS.accepts(&Value::Days { days: 0 }));
    assert!(DAYS.accepts(&Value::Days { days: MAX_DAYS }));

    // Provider-bounded 1..=30 parameter.
    assert!(!BOUNDED_JOB_AGE.accepts(&Value::Days { days: 0 }));
    assert!(BOUNDED_JOB_AGE.accepts(&Value::Days { days: 1 }));
    assert!(BOUNDED_JOB_AGE.accepts(&Value::Days { days: 30 }));
    assert!(!BOUNDED_JOB_AGE.accepts(&Value::Days { days: 31 }));
    assert!(!BOUNDED_JOB_AGE.accepts(&Value::Days { days: MAX_DAYS }));

    // Provider-bounded 14..=180 parameter.
    assert!(!BOUNDED_SOFT_DELETE.accepts(&Value::Days { days: 0 }));
    assert!(!BOUNDED_SOFT_DELETE.accepts(&Value::Days { days: 13 }));
    assert!(BOUNDED_SOFT_DELETE.accepts(&Value::Days { days: 14 }));
    assert!(BOUNDED_SOFT_DELETE.accepts(&Value::Days { days: 180 }));
    assert!(!BOUNDED_SOFT_DELETE.accepts(&Value::Days { days: 181 }));

    // Positive-only (>= 1) days parameter without an invented upper ceiling.
    assert!(!POSITIVE_DAYS.accepts(&Value::Days { days: 0 }));
    assert!(POSITIVE_DAYS.accepts(&Value::Days { days: 1 }));
    assert!(POSITIVE_DAYS.accepts(&Value::Days { days: 36500 }));
    assert!(POSITIVE_DAYS.accepts(&Value::Days { days: MAX_DAYS }));

    // Direct validator checks reject non-canonical strings and overflow.
    assert!(valid_days_in_range::<0, 30>("0"));
    for invalid in ["", "00", "01", "+1", "-1", "70000", "abc"] {
        assert!(!valid_days_in_range::<0, 30>(invalid), "{invalid}");
        assert!(!valid_positive_days(invalid), "{invalid}");
    }
    assert!(!valid_positive_days("0"));

    // Settings::conforms enforces bounds on recorded Days values.
    let params = [BOUNDED_JOB_AGE];
    let day = |days| Value::Days { days };
    let ok = Settings::defaults(&params).with_for(&params, BOUNDED_JOB_AGE.key, day(15));
    assert!(ok.conforms(&params));
    let bad = Settings::defaults(&params).with(BOUNDED_JOB_AGE.key, day(31));
    assert!(!bad.conforms(&params));
}
