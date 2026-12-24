//! The settings, judged facts and offline replay judges of two AWS tests whose default limits are
//! published by AWS: automated backups of RDS databases and the age of IAM access keys.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{
    essential_eight_settings::JudgedPayload,
    rules::{ACCESS_KEYS_ROTATED, RDS_BACKUPS},
};
use crate::{
    connector_contract::{
        Outcome,
        portable::{Judge, Judged},
    },
    test_settings::{
        self, Bounds, Control, Fixed, Kind, Parameter, ParameterInput, RuleParameterInput,
        RuleParameters, Settings, Sourced,
    },
};

/// The longest automated backup retention RDS allows, in days.
/// https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html
const RDS_MAX_RETENTION_DAYS: u16 = 35;
/// `backupRetentionMinimum` of Security Hub CSPM RDS.11.
const DEFAULT_RDS_RETENTION_DAYS: u16 = 7;
/// `maxAccessKeyAge` of Security Hub CSPM IAM.3, from the CIS AWS Foundations Benchmark.
const DEFAULT_KEY_AGE_DAYS: u16 = 90;
/// The largest age a workspace may set for an access key, in days: ten years.
const MAX_KEY_AGE_DAYS: u16 = 3650;

pub const MIN_RETENTION_DAYS: Parameter = Parameter {
    key: "min_retention_days",
    label: "Minimum backup retention",
    description: "The fewest days RDS must keep the automated backups of each database.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_RDS_RETENTION_DAYS),
        source: "AWS Security Hub CSPM",
        version: "RDS.11",
    }),
    valid_name: test_settings::valid_days_in_range::<1, RDS_MAX_RETENTION_DAYS>,
    name_hint: "1 to 35 days, the retention RDS allows",
    ignore_case: false,
};

pub const MAX_ACCESS_KEY_AGE_DAYS: Parameter = Parameter {
    key: "max_access_key_age_days",
    label: "Maximum access key age",
    description: "The most days an active access key may go without being replaced.",
    kind: Kind::Days,
    default: Some(Sourced {
        value: Fixed::Days(DEFAULT_KEY_AGE_DAYS),
        source: "AWS Security Hub CSPM",
        version: "IAM.3",
    }),
    valid_name: test_settings::valid_days_in_range::<1, MAX_KEY_AGE_DAYS>,
    name_hint: "1 to 3650 days",
    ignore_case: false,
};

pub(crate) const RDS_BACKUPS_PARAMS: RuleParameters = RuleParameters {
    rule_id: RDS_BACKUPS.id,
    parameters: &[MIN_RETENTION_DAYS],
};

pub(crate) const ACCESS_KEYS_PARAMS: RuleParameters = RuleParameters {
    rule_id: ACCESS_KEYS_ROTATED.id,
    parameters: &[MAX_ACCESS_KEY_AGE_DAYS],
};

const fn days_input(max: u16) -> ParameterInput {
    ParameterInput {
        control: Control::Days,
        bounds: Some(Bounds {
            min: 1,
            max: Some(max as u32),
        }),
        options: &[],
    }
}

pub const POSTURE_PARAMETER_INPUTS: [RuleParameterInput; 2] = [
    RuleParameterInput {
        rule_id: RDS_BACKUPS.id,
        key: MIN_RETENTION_DAYS.key,
        input: days_input(RDS_MAX_RETENTION_DAYS),
    },
    RuleParameterInput {
        rule_id: ACCESS_KEYS_ROTATED.id,
        key: MAX_ACCESS_KEY_AGE_DAYS.key,
        input: days_input(MAX_KEY_AGE_DAYS),
    },
];

pub const POSTURE_JUDGES: [Judge; 2] = [
    Judge {
        rule_id: RDS_BACKUPS.id,
        rule_version: RDS_BACKUPS.version,
        judge: judge_rds_backups,
    },
    Judge {
        rule_id: ACCESS_KEYS_ROTATED.id,
        rule_version: ACCESS_KEYS_ROTATED.version,
        judge: judge_access_keys,
    },
];

/// What the RDS backup test read, enough to judge it again.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RdsBackups {
    /// Databases whose retention RDS stated.
    pub(crate) databases: usize,
    /// The shortest retention among them, in days; 0 means automated backups are off.
    pub(crate) shortest_days: Option<u32>,
    pub(crate) read_incomplete: bool,
}

/// What the access key test read, enough to judge it again.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct AccessKeys {
    /// Active access keys whose last rotation IAM stated.
    pub(crate) active: usize,
    pub(crate) oldest_rotated: Option<DateTime<Utc>>,
    pub(crate) read_incomplete: bool,
}

/// Whole days since an access key was created or last replaced; negative for any date
/// after the run.
pub(crate) fn key_age_days(rotated: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    (now - rotated)
        .num_seconds()
        .div_euclid(chrono::TimeDelta::days(1).num_seconds())
}

pub(crate) fn min_retention(settings: &Settings) -> Option<u32> {
    settings.days(MIN_RETENTION_DAYS.key).map(u32::from)
}

pub(crate) fn max_key_age(settings: &Settings) -> Option<i64> {
    settings.days(MAX_ACCESS_KEY_AGE_DAYS.key).map(i64::from)
}

/// A failure stands beside a gap; a gap is never a pass; nothing to judge does not apply.
fn verdict(fails: bool, read_incomplete: bool, judged: usize) -> Outcome {
    if fails {
        Outcome::Failed
    } else if read_incomplete {
        Outcome::InsufficientEvidence
    } else if judged == 0 {
        Outcome::NotApplicable
    } else {
        Outcome::Passed
    }
}

/// Replays a record of `parameters`; `evaluate` gives none for facts that contradict each other.
fn replay<T: DeserializeOwned>(
    judged: &Judged<'_>,
    parameters: &RuleParameters,
    evaluate: impl FnOnce(T) -> Option<Outcome>,
) -> Option<Outcome> {
    if !judged.settings.conforms(parameters.parameters) {
        return None;
    }
    match serde_json::from_value::<JudgedPayload<T>>(judged.judged.clone()).ok()? {
        JudgedPayload::Unreadable { call } => {
            (!call.is_empty()).then_some(Outcome::InsufficientEvidence)
        }
        JudgedPayload::Evaluated(facts) => evaluate(facts),
    }
}

fn judge_rds_backups(judged: &Judged<'_>) -> Option<Outcome> {
    replay(judged, &RDS_BACKUPS_PARAMS, |facts: RdsBackups| {
        let least = min_retention(&judged.settings)?;
        if (facts.databases == 0) != facts.shortest_days.is_none() {
            return None;
        }
        let fails = facts.shortest_days.is_some_and(|days| days < least);
        Some(verdict(fails, facts.read_incomplete, facts.databases))
    })
}

fn judge_access_keys(judged: &Judged<'_>) -> Option<Outcome> {
    replay(judged, &ACCESS_KEYS_PARAMS, |facts: AccessKeys| {
        let most = max_key_age(&judged.settings)?;
        if (facts.active == 0) != facts.oldest_rotated.is_none() {
            return None;
        }
        let age = facts
            .oldest_rotated
            .map(|rotated| key_age_days(rotated, judged.finished_at));
        if age.is_some_and(|age| age < 0) {
            return None;
        }
        let fails = age.is_some_and(|age| age > most);
        Some(verdict(fails, facts.read_incomplete, facts.active))
    })
}
