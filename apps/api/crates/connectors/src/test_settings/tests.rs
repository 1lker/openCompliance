use chrono::{NaiveDate, TimeDelta, Utc};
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
fn a_value_fits_only_its_own_kind_and_each_name_rule() {
    assert!(DAYS.accepts(&Value::Days { days: 0 }));
    assert!(!DAYS.accepts(&Value::Names { names: vec![] }));
    assert!(REPOSITORIES.accepts(&Value::Names {
        names: vec![" octo/app ".into()]
    }));
    assert!(!REPOSITORIES.accepts(&Value::Names {
        names: vec!["octo".into()]
    }));
    assert!(!REPOSITORIES.accepts(&Value::Names {
        names: vec!["  ".into()]
    }));
    assert!(RANGE.accepts(&Value::Range { min: 3, max: 3 }));
    assert!(!RANGE.accepts(&Value::Range { min: 4, max: 3 }));
    let label = Parameter {
        kind: Kind::Label,
        ..DAYS
    };
    assert!(label.accepts(&Value::Label {
        label: "security".into()
    }));
    assert!(!label.accepts(&Value::Label { label: " ".into() }));
}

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

#[test]
fn names_are_recorded_trimmed_sorted_and_once() {
    let set = Settings::defaults(&[REPOSITORIES]).with(
        "repositories",
        Value::Names {
            names: vec!["octo/b ".into(), " octo/a".into(), "octo/b".into()],
        },
    );
    assert_eq!(
        set.names("repositories"),
        Some(vec!["octo/a".to_owned(), "octo/b".to_owned()])
    );
}

#[test]
fn names_whose_case_means_nothing_are_stored_once_in_lower_case() {
    let names = || Value::Names {
        names: vec!["Octo/App".into(), "octo/app".into(), " OCTO/web".into()],
    };
    let folded = Parameter {
        ignore_case: true,
        ..REPOSITORIES
    };
    assert_eq!(
        folded.normalized(names()),
        Value::Names {
            names: vec!["octo/app".into(), "octo/web".into()]
        }
    );
    assert_eq!(
        REPOSITORIES.normalized(names()),
        Value::Names {
            names: vec!["OCTO/web".into(), "Octo/App".into(), "octo/app".into()]
        }
    );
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
fn a_list_or_a_label_holds_no_more_than_one_change_body() {
    let names = |count: usize| Value::Names {
        names: (0..count).map(|n| format!("octo/r{n:05}")).collect(),
    };
    let fits = |count: usize| serde_json::to_vec(&names(count)).unwrap().len() <= BODY_LIMIT;
    let most = (1..).take_while(|count| fits(*count)).last().unwrap();
    assert!(REPOSITORIES.accepts(&names(most)));
    assert!(!REPOSITORIES.accepts(&names(most + 1)));
    let label = Parameter {
        kind: Kind::Label,
        ..DAYS
    };
    let empty = serde_json::to_vec(&Value::Label {
        label: String::new(),
    })
    .unwrap()
    .len();
    let longest = BODY_LIMIT - empty;
    assert!(label.accepts(&Value::Label {
        label: "a".repeat(longest)
    }));
    assert!(!label.accepts(&Value::Label {
        label: "a".repeat(longest + 1)
    }));
}

#[test]
fn recorded_settings_conform_only_with_each_parameter_once_and_a_value_it_accepts() {
    let parameters = [DAYS, REPOSITORIES, RANGE];
    let defaults = Settings::defaults(&parameters);
    assert!(defaults.conforms(&parameters));
    let set = defaults
        .clone()
        .with("days", Value::Days { days: 7 })
        .with("repositories", Value::Names { names: vec![] });
    assert!(set.conforms(&parameters));
    let mut settings = set.clone().into_vec();
    settings.pop();
    assert!(!Settings::new(settings).conforms(&parameters));
    let mut settings = set.clone().into_vec();
    settings.push(settings[0].clone());
    assert!(!Settings::new(settings).conforms(&parameters));
    for (key, state) in [
        (
            "days",
            State::Operator {
                value: Value::Names { names: vec![] },
            },
        ),
        ("days", State::None),
        (
            "repositories",
            State::Operator {
                value: Value::Names {
                    names: vec!["octo".into()],
                },
            },
        ),
        ("range", State::Unset),
        (
            "range",
            State::Operator {
                value: Value::Range { min: 4, max: 3 },
            },
        ),
        // An empty list the operator set is "none", never an operator's value.
        (
            "repositories",
            State::Operator {
                value: Value::Names { names: vec![] },
            },
        ),
        // A default is only the parameter's own published one: none for a parameter without
        // one, and never another value, source or version.
        (
            "days",
            State::Default {
                value: Value::Days { days: 3650 },
                source: "A published baseline".into(),
                version: "v1".into(),
            },
        ),
        (
            "repositories",
            State::Default {
                value: Value::Names { names: vec![] },
                source: "A published baseline".into(),
                version: "v1".into(),
            },
        ),
        (
            "range",
            State::Default {
                value: Value::Range { min: 1, max: 99 },
                source: "A published baseline".into(),
                version: "v1".into(),
            },
        ),
        (
            "range",
            State::Default {
                value: Value::Range { min: 2, max: 8 },
                source: "Another baseline".into(),
                version: "v1".into(),
            },
        ),
        (
            "range",
            State::Default {
                value: Value::Range { min: 2, max: 8 },
                source: "A published baseline".into(),
                version: "v2".into(),
            },
        ),
    ] {
        let shown = format!("{key} {state:?}");
        let mut settings = set.clone().into_vec();
        settings
            .iter_mut()
            .find(|setting| setting.key == key)
            .unwrap()
            .state = state;
        assert!(!Settings::new(settings).conforms(&parameters), "{shown}");
    }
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

fn valid_resilience_mode(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "cross-region" | "cross-account" | "air-gapped" | "cross-region-or-account"
    )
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

const REQUIRE_CMK: Parameter = Parameter {
    key: "backup_require_cmk",
    label: "Require customer-managed KMS key",
    description: "Whether vaults must use a customer-managed key.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_bool_label,
    name_hint: "true or false",
    ignore_case: true,
};

const WINDOW_HOURS: Parameter = Parameter {
    key: "cw_app_control_event_window_hours",
    label: "Event window (hours)",
    description: "Positive whole number of hours to inspect.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_positive_hours,
    name_hint: "positive whole number of hours (>= 1)",
    ignore_case: false,
};

const RESILIENCE_MODE: Parameter = Parameter {
    key: "backup_resilience_mode",
    label: "Backup resilience mode",
    description: "Required cross-region, cross-account, or air-gapped vault mode.",
    kind: Kind::Label,
    default: None,
    valid_name: valid_resilience_mode,
    name_hint: "cross-region, cross-account, air-gapped, or cross-region-or-account",
    ignore_case: true,
};

const SUPPORT_OVERRIDES: Parameter = Parameter {
    key: SUPPORT_DATE_OVERRIDES_KEY,
    label: "Support-date overrides",
    description: "Per-workspace end-of-support date overrides.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_override_entry,
    name_hint: "<key>=<YYYY-MM-DD>",
    ignore_case: true,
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

#[test]
fn label_parameters_validate_fold_case_and_enforce_conformance() {
    let label = |text: &str| Value::Label {
        label: text.to_owned(),
    };

    // Boolean labels accept true/false case-insensitively and normalize to lower case.
    for valid in ["true", "false", "TRUE", "False", " true "] {
        assert!(REQUIRE_CMK.accepts(&label(valid)), "{valid}");
    }
    for invalid in ["", " ", "yes", "no", "1", "0", "maybe", "true\n"] {
        assert!(!REQUIRE_CMK.accepts(&label(invalid)), "{invalid:?}");
    }
    assert_eq!(REQUIRE_CMK.normalized(label(" TRUE ")), label("true"));
    assert_eq!(REQUIRE_CMK.normalized(label("False")), label("false"));
    assert_eq!(
        REQUIRE_CMK.normalized(REQUIRE_CMK.normalized(label(" TRUE "))),
        label("true")
    );

    // Positive hour labels enforce canonical ASCII digits >= 1 with no leading zeros or sign.
    for valid in ["1", "24", "168", "4294967295", " 24 "] {
        assert!(WINDOW_HOURS.accepts(&label(valid)), "{valid}");
    }
    for invalid in ["", "0", "00", "01", "+1", "-1", "24h", "1.5", "4294967296"] {
        assert!(!WINDOW_HOURS.accepts(&label(invalid)), "{invalid}");
    }

    // Custom allowlist label folds case and rejects non-canonical underscore forms.
    for valid in [
        "cross-region",
        "Cross-Account",
        " AIR-GAPPED ",
        "cross-region-or-account",
    ] {
        assert!(RESILIENCE_MODE.accepts(&label(valid)), "{valid}");
    }
    for invalid in ["cross_region", "cross_account", "invalid", ""] {
        assert!(!RESILIENCE_MODE.accepts(&label(invalid)), "{invalid}");
    }
    let normalized = RESILIENCE_MODE.normalized(label(" Cross-Account "));
    assert_eq!(normalized, label("cross-account"));
    assert_eq!(RESILIENCE_MODE.normalized(normalized.clone()), normalized);

    // Existing ignore_case: false label parameters preserve original case after trimming.
    let preserve = Parameter {
        kind: Kind::Label,
        ..DAYS
    };
    assert_eq!(preserve.normalized(label(" Security ")), label("Security"));

    // Settings::with_for normalizes ignore_case labels so Settings::conforms passes, while
    // unnormalized case or invalid values are rejected by conforms.
    let params = [REQUIRE_CMK, WINDOW_HOURS, RESILIENCE_MODE];
    let conforming = Settings::defaults(&params)
        .with_for(&params, REQUIRE_CMK.key, label(" TRUE "))
        .with_for(&params, WINDOW_HOURS.key, label(" 24 "))
        .with_for(&params, RESILIENCE_MODE.key, label(" Cross-Region "));
    assert!(conforming.conforms(&params));
    assert_eq!(conforming.label(REQUIRE_CMK.key).as_deref(), Some("true"));
    assert_eq!(conforming.label(WINDOW_HOURS.key).as_deref(), Some("24"));
    assert_eq!(
        conforming.label(RESILIENCE_MODE.key).as_deref(),
        Some("cross-region")
    );

    let unnormalized = Settings::defaults(&params).with(REQUIRE_CMK.key, label("TRUE"));
    assert!(!unnormalized.conforms(&params));
    let invalid = Settings::defaults(&params).with(WINDOW_HOURS.key, label("0"));
    assert!(!invalid.conforms(&params));
}

#[test]
fn support_date_overrides_enforce_strict_dates_formatting_and_unique_keys() {
    let list = |items: &[&str]| Value::Names {
        names: items.iter().map(|item| (*item).to_owned()).collect(),
    };

    for valid in [
        "Red Hat Enterprise Linux:8.10=2029-05-31",
        "Amazon Linux:2=2026-06-30",
        "ubuntu-pro-2204-lts=2032-04-30",
        "cloud-functions:python310=2026-10-04",
        "gke:1.30=2028-02-29",
    ] {
        let value = list(&[valid]);
        assert!(valid_override_entry(valid), "{valid}");
        assert!(SUPPORT_OVERRIDES.accepts(&value), "{valid}");
    }

    // Outer whitespace on an item is trimmed by accepts and normalized, while unnormalized
    // whitespace fails Settings::conforms.
    let padded = list(&[" Ubuntu:22.04=2030-04-30 "]);
    assert!(SUPPORT_OVERRIDES.accepts(&padded));
    assert_eq!(
        SUPPORT_OVERRIDES.normalized(padded),
        list(&["ubuntu:22.04=2030-04-30"])
    );

    for invalid in [
        "",
        "ubuntu:22.04",
        "=2029-05-31",
        ":8=2029-05-31",
        "rhel:=2029-05-31",
        "rhel::8=2029-05-31",
        "ubuntu:22.04=2026-02-30",
        "ubuntu:22.04=2026-02-29",
        "ubuntu:22.04=2026-1-5",
        "ubuntu:22.04=2026-01-5",
        "ubuntu:22.04=+02026-1-5",
        "ubuntu:22.04=2026/01/05",
        "ubuntu:22.04=not-a-date",
        "ubuntu:22.04 =2030-04-30",
        "ubuntu:22.04= 2030-04-30",
        "ubuntu :22.04=2030-04-30",
        "ubuntu: 22.04=2030-04-30",
        "Red  Hat:8=2029-05-31",
        "Red\tHat:8=2029-05-31",
        "Red\u{00A0}Hat:8=2029-05-31",
        "Red\nHat:8=2029-05-31",
        "a=b=2029-05-31",
    ] {
        let value = list(&[invalid]);
        assert!(!valid_override_entry(invalid), "{invalid:?}");
        assert!(!SUPPORT_OVERRIDES.accepts(&value), "{invalid:?}");
    }

    // Identical duplicates (even differing in case) are accepted and collapse cleanly.
    let same = list(&["Ubuntu:22.04=2030-04-30", "ubuntu:22.04=2030-04-30"]);
    assert!(SUPPORT_OVERRIDES.accepts(&same));
    assert_eq!(
        SUPPORT_OVERRIDES.normalized(same),
        list(&["ubuntu:22.04=2030-04-30"])
    );

    // Conflicting dates for the same canonical key are refused.
    let conflict = list(&["Ubuntu:22.04=2030-04-30", "ubuntu:22.04=2031-04-30"]);
    assert!(!SUPPORT_OVERRIDES.accepts(&conflict));

    // Empty list (State::None) is accepted.
    assert!(SUPPORT_OVERRIDES.accepts(&list(&[])));
    let params = [SUPPORT_OVERRIDES];
    let none = Settings::defaults(&params).with_for(&params, SUPPORT_OVERRIDES.key, list(&[]));
    assert!(none.conforms(&params));
    assert_eq!(none.get(SUPPORT_OVERRIDES.key).unwrap().state, State::None);
}

#[test]
fn setting_parsers_and_missing_detail_cover_bool_hours_and_overrides() {
    let label = |text: &str| Value::Label {
        label: text.to_owned(),
    };
    let cmk = REQUIRE_CMK.key;
    let hours = WINDOW_HOURS.key;
    let overrides = SUPPORT_OVERRIDES.key;
    let params = [REQUIRE_CMK, WINDOW_HOURS, SUPPORT_OVERRIDES];
    let unset = Settings::defaults(&params);
    assert_eq!(parse_bool_setting(&unset, cmk), None);
    assert_eq!(parse_hours_setting(&unset, hours), None);
    assert!(parse_override_entries(&unset, overrides).is_empty());

    let configured = unset
        .clone()
        .with_for(&params, cmk, label("TRUE"))
        .with_for(&params, hours, label("168"))
        .with_for(
            &params,
            overrides,
            Value::Names {
                names: vec![
                    "Red Hat Enterprise Linux:8=2030-05-31".into(),
                    "ubuntu-pro-2204-lts=2032-04-30".into(),
                ],
            },
        );
    assert!(configured.conforms(&params));
    assert_eq!(parse_bool_setting(&configured, cmk), Some(true));
    assert_eq!(parse_hours_setting(&configured, hours), Some(168));
    let expected = BTreeMap::from([
        (
            "red hat enterprise linux:8".to_owned(),
            NaiveDate::from_ymd_opt(2030, 5, 31).unwrap(),
        ),
        (
            "ubuntu-pro-2204-lts".to_owned(),
            NaiveDate::from_ymd_opt(2032, 4, 30).unwrap(),
        ),
    ]);
    assert_eq!(parse_override_entries(&configured, overrides), expected);

    let false_set = unset.clone().with_for(&params, cmk, label("False"));
    assert_eq!(parse_bool_setting(&false_set, cmk), Some(false));

    let empty = Value::Names { names: Vec::new() };
    let none = unset.clone().with_for(&params, overrides, empty);
    assert!(parse_override_entries(&none, overrides).is_empty());

    // Invalid manually-constructed values return None from parsers rather than panicking.
    let malformed = unset.with(cmk, label("maybe")).with(hours, label("01"));
    assert_eq!(parse_bool_setting(&malformed, cmk), None);
    assert_eq!(parse_hours_setting(&malformed, hours), None);

    let detail = missing_setting_detail(&BOUNDED_JOB_AGE);
    assert!(detail.contains(BOUNDED_JOB_AGE.label), "{detail}");
    assert!(detail.contains(BOUNDED_JOB_AGE.key), "{detail}");
    assert!(detail.contains("Settings"), "{detail}");
}

const CURRENCY_OVERRIDES: Parameter = Parameter {
    key: RELEASE_CURRENCY_OVERRIDES_KEY,
    label: "Release currency overrides",
    description: "Workspace release currency overrides for N / N-1 evaluation.",
    kind: Kind::Names,
    default: None,
    valid_name: valid_currency_override_entry,
    name_hint: "ubuntu:22.04=older",
    ignore_case: true,
};

#[test]
fn release_currency_overrides_enforce_allowed_values_formatting_and_unique_keys() {
    let list = |items: &[&str]| Value::Names {
        names: items.iter().map(|item| (*item).to_owned()).collect(),
    };

    for valid in [
        "Red Hat Enterprise Linux:9=previous",
        "Ubuntu:26.04=latest",
        "chromeos:150=older",
        "ubuntu-pro-2204-lts=OLDER",
    ] {
        let value = list(&[valid]);
        assert!(valid_currency_override_entry(valid), "{valid}");
        assert!(CURRENCY_OVERRIDES.accepts(&value), "{valid}");
    }

    let padded = list(&[" Ubuntu:24.04=Previous "]);
    assert!(CURRENCY_OVERRIDES.accepts(&padded));
    assert_eq!(
        CURRENCY_OVERRIDES.normalized(padded),
        list(&["ubuntu:24.04=previous"])
    );

    for invalid in [
        "",
        "ubuntu:24.04",
        "=latest",
        ":8=previous",
        "rhel:=older",
        "rhel::8=older",
        "ubuntu:24.04=current",
        "ubuntu:24.04=2029-05-31",
        "ubuntu:24.04=n-1",
        "ubuntu:24.04 =latest",
        "ubuntu:24.04= latest",
        "Red  Hat:8=older",
        "a=b=latest",
    ] {
        let value = list(&[invalid]);
        assert!(!valid_currency_override_entry(invalid), "{invalid:?}");
        assert!(!CURRENCY_OVERRIDES.accepts(&value), "{invalid:?}");
    }

    let same = list(&["Ubuntu:22.04=Older", "ubuntu:22.04=older"]);
    assert!(CURRENCY_OVERRIDES.accepts(&same));
    assert_eq!(
        CURRENCY_OVERRIDES.normalized(same),
        list(&["ubuntu:22.04=older"])
    );

    let conflict = list(&["Ubuntu:22.04=previous", "ubuntu:22.04=older"]);
    assert!(!CURRENCY_OVERRIDES.accepts(&conflict));

    let params = [CURRENCY_OVERRIDES];
    let configured = Settings::defaults(&params).with_for(
        &params,
        CURRENCY_OVERRIDES.key,
        list(&["Ubuntu:26.04=Latest", "chromeos:150=older"]),
    );
    assert!(configured.conforms(&params));
    assert_eq!(
        parse_currency_override_entries(&configured, CURRENCY_OVERRIDES.key),
        BTreeMap::from([
            (
                "chromeos:150".to_owned(),
                crate::lifecycle_catalog::ReleaseCurrency::Older,
            ),
            (
                "ubuntu:26.04".to_owned(),
                crate::lifecycle_catalog::ReleaseCurrency::Latest,
            ),
        ])
    );

    let none = Settings::defaults(&params).with_for(&params, CURRENCY_OVERRIDES.key, list(&[]));
    assert!(none.conforms(&params));
    assert_eq!(none.get(CURRENCY_OVERRIDES.key).unwrap().state, State::None);
    assert!(parse_currency_override_entries(&none, CURRENCY_OVERRIDES.key).is_empty());
}

#[test]
fn fixed_hours_default_resolves_as_label_and_conforms() {
    const HOURS: Parameter = Parameter {
        key: "max_age_hours",
        label: "Maximum age (hours)",
        description: "Whole hours allowed before failure.",
        kind: Kind::Label,
        default: Some(Sourced {
            value: Fixed::Hours(24),
            source: "A published baseline",
            version: "v1",
        }),
        valid_name: valid_positive_hours,
        name_hint: "positive whole hours",
        ignore_case: false,
    };

    let defaults = Settings::defaults(&[HOURS]);
    assert!(defaults.conforms(&[HOURS]));
    assert_eq!(
        defaults.get(HOURS.key).unwrap().state,
        State::Default {
            value: Value::Label {
                label: "24".to_owned(),
            },
            source: "A published baseline".to_owned(),
            version: "v1".to_owned(),
        }
    );
    assert_eq!(defaults.label(HOURS.key).as_deref(), Some("24"));
    assert_eq!(
        setting_text(defaults.get(HOURS.key).unwrap()),
        "24, default (A published baseline, v1)"
    );
}

#[test]
fn fixed_hours_default_serializes_as_label() {
    const SOURCED_HOURS: Parameter = Parameter {
        key: "internet_facing_max_scan_hours",
        label: "Internet-facing scan window (hours)",
        description: "Maximum hours since an internet-facing machine was scanned.",
        kind: Kind::Label,
        default: Some(Sourced {
            value: Fixed::Hours(24),
            source: "ACSC ISM",
            version: "ISM-1698",
        }),
        valid_name: valid_positive_hours,
        name_hint: "positive whole number of hours (>= 1)",
        ignore_case: false,
    };

    let expected = Value::Label { label: "24".into() };
    assert_eq!(SOURCED_HOURS.default.unwrap().as_value(), expected);

    let defaults = Settings::defaults(&[SOURCED_HOURS]);
    assert!(defaults.conforms(&[SOURCED_HOURS]));
    assert_eq!(
        defaults.get(SOURCED_HOURS.key).unwrap().state,
        State::Default {
            value: expected,
            source: "ACSC ISM".to_owned(),
            version: "ISM-1698".to_owned(),
        }
    );
    assert_eq!(parse_hours_setting(&defaults, SOURCED_HOURS.key), Some(24));
    assert_eq!(
        serde_json::to_value(defaults.get(SOURCED_HOURS.key).unwrap()).unwrap(),
        json!({
            "key": "internet_facing_max_scan_hours",
            "label": "Internet-facing scan window (hours)",
            "state": "default",
            "value": { "kind": "label", "label": "24" },
            "source": "ACSC ISM",
            "version": "ISM-1698"
        })
    );
    assert_eq!(
        setting_text(defaults.get(SOURCED_HOURS.key).unwrap()),
        "24, default (ACSC ISM, ISM-1698)"
    );

    assert!(SOURCED_HOURS.accepts(&Value::Label { label: "1".into() }));
    assert!(!SOURCED_HOURS.accepts(&Value::Label { label: "0".into() }));
    assert!(!SOURCED_HOURS.accepts(&Value::Count { count: 24 }));
}
