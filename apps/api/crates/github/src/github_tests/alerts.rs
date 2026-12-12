//! The alert tests: the open Dependabot, code scanning and secret scanning alerts of each
//! selected repository, each judged against the days the operator set for fixing it.
//!
//! The days have no default: no published source states one. With the days unset, open alerts
//! of the judged severity leave the result insufficient and name the setting it waits for; with
//! none open, the result passes. A feature that is off, a listing that was not read in full or a
//! permission the installation has not accepted is insufficient evidence, never a pass.
//!
//! Each result records what it judged (whether the feature is on, whether the listing was read in
//! full, and per setting the number of open alerts and when the oldest opened) and the settings it
//! judged with, so replay judges the record again with the recorded values, never the live ones.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgConnection;

use super::{
    evaluate::{
        CodeScanning, CodeScanningState, Evaluation, Gap, RepositoryFacts, Source, unread,
    },
    rules::{
        CODE_SCANNING_CRITICAL_HIGH, DEPENDABOT_CRITICAL, DEPENDABOT_HIGH, DEPENDABOT_MEDIUM_LOW,
        SECRET_ALERTS_RESOLVED,
    },
    run,
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, Observation, Outcome, RuleIdentity, Target,
        portable::{Judge, Judged},
    },
    test_settings::{self, Kind, Parameter, RuleParameters, Settings},
};

/// One open alert: its number, its severity (for a secret scanning alert, the type of secret),
/// when GitHub opened it, and what else the record names it by. Never the secret or any part of
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Alert {
    pub number: u64,
    pub kind: String,
    pub created_at: DateTime<Utc>,
    /// The alert's metadata the record keeps, none of it secret: for Dependabot the severity,
    /// package, ecosystem and advisory ids; for code scanning the security severity, rule and
    /// tool; for secret scanning the type of secret and its validity.
    pub about: String,
}

/// One repository's open alerts of each kind, each listing read through every page. `None` when
/// the listing was not read because GitHub shows the feature off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenAlerts {
    pub dependabot: Option<Source<Vec<Alert>>>,
    pub code_scanning: Option<Source<Vec<Alert>>>,
    pub secret_scanning: Option<Source<Vec<Alert>>>,
}

/// Which listing a rule judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Dependabot,
    CodeScanning,
    SecretScanning,
}

impl Family {
    /// The feature's name, as GitHub's settings name it.
    fn feature(self) -> &'static str {
        match self {
            Self::Dependabot => "Dependabot alerts",
            Self::CodeScanning => "Code scanning",
            Self::SecretScanning => "Secret scanning",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Self::Dependabot => "are",
            Self::CodeScanning | Self::SecretScanning => "is",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::Dependabot => "dependabot",
            Self::CodeScanning => "code-scanning",
            Self::SecretScanning => "secret-scanning",
        }
    }

    /// Whether GitHub shows the feature on, from the reads the feature tests already make.
    pub fn on(self, facts: &RepositoryFacts) -> Source<bool> {
        match self {
            Self::Dependabot => facts.dependabot_alerts,
            Self::CodeScanning => {
                let CodeScanning {
                    default_setup,
                    analyses,
                } = facts.code_scanning;
                match (default_setup, analyses) {
                    (Ok(CodeScanningState::On), _) | (_, Some(Ok(CodeScanningState::On))) => {
                        Ok(true)
                    }
                    (Err(gap), _) | (_, Some(Err(gap))) => Err(gap),
                    _ => Ok(false),
                }
            }
            Self::SecretScanning => match &facts.secret_scanning {
                Err(gap) => Err(*gap),
                Ok((Some(scanning), _)) if scanning == "enabled" => Ok(true),
                Ok((Some(scanning), _)) if scanning == "disabled" => Ok(false),
                Ok(_) => Err(Gap::because(CoverageReason::SourceUnavailable)),
            },
        }
    }

    fn listing(self, alerts: &OpenAlerts) -> Option<&Source<Vec<Alert>>> {
        match self {
            Self::Dependabot => alerts.dependabot.as_ref(),
            Self::CodeScanning => alerts.code_scanning.as_ref(),
            Self::SecretScanning => alerts.secret_scanning.as_ref(),
        }
    }
}

/// The alerts one setting judges: those of `severities`, or every alert when it is empty.
#[derive(Clone, Copy, Debug)]
pub struct Group {
    pub severities: &'static [&'static str],
    pub parameter: Parameter,
    /// The alerts it judges, in a sentence: "critical alerts".
    pub noun: &'static str,
}

impl Group {
    fn judges(&self, alert: &Alert) -> bool {
        self.severities.is_empty() || self.severities.contains(&alert.kind.as_str())
    }
}

/// One alert rule: the listing it judges and the setting of each group of alerts.
#[derive(Clone, Copy, Debug)]
pub struct AlertRule {
    pub rule: RuleIdentity,
    pub family: Family,
    pub groups: &'static [Group],
}

const fn days(key: &'static str, label: &'static str, description: &'static str) -> Parameter {
    Parameter {
        key,
        label,
        description,
        kind: Kind::Days,
        default: None,
        valid_name: test_settings::any_name,
        name_hint: "",
        ignore_case: false,
    }
}

/// The days each group may stay open. None has a default: no published source states one for
/// these exact parameters, so each starts unset.
pub(crate) const CRITICAL_DAYS: Parameter = days(
    "critical_days",
    "Days to fix a critical alert",
    "How many days a critical Dependabot alert may stay open, from when GitHub opened it to the end of the run.",
);
pub(crate) const HIGH_DAYS: Parameter = days(
    "high_days",
    "Days to fix a high alert",
    "How many days a high severity Dependabot alert may stay open, from when GitHub opened it to the end of the run.",
);
pub(crate) const MEDIUM_DAYS: Parameter = days(
    "medium_days",
    "Days to fix a medium alert",
    "How many days a medium severity Dependabot alert may stay open, from when GitHub opened it to the end of the run.",
);
pub(crate) const LOW_DAYS: Parameter = days(
    "low_days",
    "Days to fix a low alert",
    "How many days a low severity Dependabot alert may stay open, from when GitHub opened it to the end of the run.",
);
pub const CODE_SCANNING_CRITICAL_DAYS: Parameter = days(
    "critical_days",
    "Days to fix a critical alert",
    "How many days a code scanning alert of critical security severity may stay open, from when GitHub opened it to the end of the run.",
);
pub const CODE_SCANNING_HIGH_DAYS: Parameter = days(
    "high_days",
    "Days to fix a high alert",
    "How many days a code scanning alert of high security severity may stay open, from when GitHub opened it to the end of the run.",
);
pub(crate) const SECRET_DAYS: Parameter = days(
    "resolution_days",
    "Days to resolve a secret alert",
    "How many days a secret scanning alert may stay open, from when GitHub opened it to the end of the run.",
);

/// Every alert rule, in [`super::rules::ALERT_RULES`] order.
pub const RULES: [AlertRule; 5] = [
    AlertRule {
        rule: DEPENDABOT_CRITICAL,
        family: Family::Dependabot,
        groups: &[Group {
            severities: &["critical"],
            parameter: CRITICAL_DAYS,
            noun: "critical alerts",
        }],
    },
    AlertRule {
        rule: DEPENDABOT_HIGH,
        family: Family::Dependabot,
        groups: &[Group {
            severities: &["high"],
            parameter: HIGH_DAYS,
            noun: "high severity alerts",
        }],
    },
    AlertRule {
        rule: DEPENDABOT_MEDIUM_LOW,
        family: Family::Dependabot,
        groups: &[
            Group {
                severities: &["medium"],
                parameter: MEDIUM_DAYS,
                noun: "medium severity alerts",
            },
            Group {
                severities: &["low"],
                parameter: LOW_DAYS,
                noun: "low severity alerts",
            },
        ],
    },
    AlertRule {
        rule: CODE_SCANNING_CRITICAL_HIGH,
        family: Family::CodeScanning,
        groups: &[
            Group {
                severities: &["critical"],
                parameter: CODE_SCANNING_CRITICAL_DAYS,
                noun: "critical alerts",
            },
            Group {
                severities: &["high"],
                parameter: CODE_SCANNING_HIGH_DAYS,
                noun: "high severity alerts",
            },
        ],
    },
    AlertRule {
        rule: SECRET_ALERTS_RESOLVED,
        family: Family::SecretScanning,
        groups: &[Group {
            severities: &[],
            parameter: SECRET_DAYS,
            noun: "secret scanning alerts",
        }],
    },
];

/// The settings of the alert rules.
pub const PARAMETERS: [RuleParameters; 5] = [
    RuleParameters {
        rule_id: DEPENDABOT_CRITICAL.id,
        parameters: &[CRITICAL_DAYS],
    },
    RuleParameters {
        rule_id: DEPENDABOT_HIGH.id,
        parameters: &[HIGH_DAYS],
    },
    RuleParameters {
        rule_id: DEPENDABOT_MEDIUM_LOW.id,
        parameters: &[MEDIUM_DAYS, LOW_DAYS],
    },
    RuleParameters {
        rule_id: CODE_SCANNING_CRITICAL_HIGH.id,
        parameters: &[CODE_SCANNING_CRITICAL_DAYS, CODE_SCANNING_HIGH_DAYS],
    },
    RuleParameters {
        rule_id: SECRET_ALERTS_RESOLVED.id,
        parameters: &[SECRET_DAYS],
    },
];

/// Every alert rule's replay judges its recorded inputs again with its recorded settings, each
/// with the settings of its own rule.
pub const JUDGES: [Judge; 5] = [
    Judge {
        rule_id: DEPENDABOT_CRITICAL.id,
        rule_version: DEPENDABOT_CRITICAL.version,
        judge: judge::<0>,
    },
    Judge {
        rule_id: DEPENDABOT_HIGH.id,
        rule_version: DEPENDABOT_HIGH.version,
        judge: judge::<1>,
    },
    Judge {
        rule_id: DEPENDABOT_MEDIUM_LOW.id,
        rule_version: DEPENDABOT_MEDIUM_LOW.version,
        judge: judge::<2>,
    },
    Judge {
        rule_id: CODE_SCANNING_CRITICAL_HIGH.id,
        rule_version: CODE_SCANNING_CRITICAL_HIGH.version,
        judge: judge::<3>,
    },
    Judge {
        rule_id: SECRET_ALERTS_RESOLVED.id,
        rule_version: SECRET_ALERTS_RESOLVED.version,
        judge: judge::<4>,
    },
];

/// The values each alert rule of one run judges with, in [`super::rules::ALERT_RULES`] order.
#[derive(Clone, Debug)]
pub struct AlertSettings(pub [Settings; 5]);

impl AlertSettings {
    /// Every parameter unset, as in a workspace that set nothing.
    pub fn defaults() -> Self {
        Self(PARAMETERS.map(|rule| Settings::defaults(rule.parameters)))
    }

    /// The same values with `key` of `rule_id` set by the operator to `days`. For tests.
    pub fn with_days(mut self, rule_id: &str, key: &str, days: u16) -> Self {
        if let Some(index) = PARAMETERS.iter().position(|rule| rule.rule_id == rule_id) {
            self.0[index] = self.0[index]
                .clone()
                .with(key, test_settings::Value::Days { days });
        }
        self
    }

    /// The values as they stand now in `workspace`. A run reads them once and records them in
    /// each result, so a change applies from the next run only.
    pub async fn resolve(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let mut settings = Self::defaults();
        for (index, rule) in PARAMETERS.iter().enumerate() {
            settings.0[index] = test_settings::resolve(&mut *connection, workspace, rule).await?;
        }
        Ok(settings)
    }
}

/// Whether the feature is on, as the record keeps it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Feature {
    On,
    Off,
    Unread,
}

/// The open alerts one setting judges, as the record keeps them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GroupInputs {
    setting: String,
    open: usize,
    oldest_opened_at: Option<DateTime<Utc>>,
}

/// What an alert rule judges. The groups are recorded only from a listing read in full.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AlertInputs {
    feature: Feature,
    listed: bool,
    groups: Vec<GroupInputs>,
}

/// Whether the oldest alert of `group` has been open longer than its days.
fn overdue(group: &GroupInputs, settings: &Settings, finished_at: DateTime<Utc>) -> bool {
    match (settings.days(&group.setting), group.oldest_opened_at) {
        (Some(days), Some(oldest)) => finished_at - oldest > Duration::days(i64::from(days)),
        _ => false,
    }
}

/// The verdict over what was read and the settings. An alert open longer than its days fails
/// whenever the listing was read in full; otherwise the feature must be on and the listing
/// complete, and a group with open alerts needs its days set.
fn outcome(inputs: &AlertInputs, settings: &Settings, finished_at: DateTime<Utc>) -> Outcome {
    if inputs.listed
        && inputs
            .groups
            .iter()
            .any(|group| overdue(group, settings, finished_at))
    {
        return Outcome::Failed;
    }
    if inputs.feature != Feature::On || !inputs.listed {
        return Outcome::InsufficientEvidence;
    }
    if inputs
        .groups
        .iter()
        .any(|group| group.open > 0 && settings.days(&group.setting).is_none())
    {
        return Outcome::InsufficientEvidence;
    }
    Outcome::Passed
}

/// Replays a record of [`RULES`]`[RULE]` only when it holds what that rule records: a group for
/// each of its settings, in order, exactly when the listing was read in full, and in each group an
/// oldest opening time exactly when an alert is open.
fn judge<const RULE: usize>(judged: &Judged<'_>) -> Option<Outcome> {
    let rule = &RULES[RULE];
    let inputs: AlertInputs = serde_json::from_value(judged.judged.clone()).ok()?;
    let grouped = if inputs.listed {
        inputs.groups.len() == rule.groups.len()
            && inputs
                .groups
                .iter()
                .zip(rule.groups)
                .all(|(inputs, group)| inputs.setting == group.parameter.key)
    } else {
        inputs.groups.is_empty()
    };
    let dated = inputs
        .groups
        .iter()
        .all(|group| (group.open > 0) == group.oldest_opened_at.is_some());
    let recorded = PARAMETERS
        .iter()
        .find(|parameters| parameters.rule_id == rule.rule.id)
        .is_some_and(|parameters| judged.settings.conforms(parameters.parameters));
    (grouped && dated && recorded).then(|| outcome(&inputs, &judged.settings, judged.finished_at))
}

/// The fact that counts the alerts a recorded result leaves out to stay within its export size.
fn left_out(family: Family, count: usize) -> (String, String, String) {
    fact(
        format!("{}-alerts-not-listed", family.key()),
        "Not listed",
        format!("{count} more of the alerts named above are counted and not listed here."),
    )
}

fn fact(key: String, label: &str, detail: String) -> (String, String, String) {
    (key, label.to_owned(), detail)
}

fn day_text(days: u16) -> String {
    test_settings::value_text(&test_settings::Value::Days { days })
}

/// One rule's result on one repository, judged with its settings, which it records with what it
/// judged. `facts` is `Err` when the repository itself could not be read.
pub fn result(
    workspace: &str,
    rule: &AlertRule,
    target: Target,
    facts: Result<&RepositoryFacts, Gap>,
    settings: &Settings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> CheckResult {
    let family = rule.family;
    let (feature, listing) = match facts {
        Ok(facts) => (family.on(facts), family.listing(&facts.alerts)),
        Err(gap) => (Err(gap), None),
    };
    let mut gaps: Vec<Gap> = Vec::new();
    let shown = match feature {
        Ok(true) => format!("{} {} on.", family.feature(), family.verb()),
        Ok(false) => format!(
            "{} {} off, so no list of alerts shows the repository free of them.",
            family.feature(),
            family.verb()
        ),
        Err(gap) => {
            gaps.push(gap);
            unread(&gap)
        }
    };
    let mut detail = vec![fact(
        format!("{}-feature", family.key()),
        family.feature(),
        shown,
    )];
    let listed: Option<&Vec<Alert>> = match (facts, listing) {
        (Err(_), _) => None,
        (Ok(_), None) => {
            detail.push(fact(
                format!("{}-alerts", family.key()),
                "Open alerts",
                format!("Not listed: {} {} off.", family.feature(), family.verb()),
            ));
            None
        }
        (Ok(_), Some(Err(gap))) => {
            if !gaps.contains(gap) {
                gaps.push(*gap);
            }
            detail.push(fact(
                format!("{}-alerts", family.key()),
                "Open alerts",
                unread(gap),
            ));
            None
        }
        (Ok(_), Some(Ok(alerts))) => {
            detail.push(fact(
                format!("{}-alerts", family.key()),
                "Open alerts",
                format!("{} open alerts listed through every page.", alerts.len()),
            ));
            Some(alerts)
        }
    };
    if let Err(gap) = facts {
        gaps = vec![gap];
        detail = vec![fact("repository".to_owned(), "Repository", unread(&gap))];
    }
    let groups: Vec<GroupInputs> = listed.map_or_else(Vec::new, |alerts| {
        rule.groups
            .iter()
            .map(|group| {
                let judged: Vec<&Alert> =
                    alerts.iter().filter(|alert| group.judges(alert)).collect();
                GroupInputs {
                    setting: group.parameter.key.to_owned(),
                    open: judged.len(),
                    oldest_opened_at: judged.iter().map(|alert| alert.created_at).min(),
                }
            })
            .collect()
    });
    // The alerts the result names: each one open longer than its days, or, while the days are
    // not set, each one open.
    let mut named: Vec<(String, String, String)> = Vec::new();
    if let Some(alerts) = listed {
        for group in rule.groups {
            let mut judged: Vec<&Alert> =
                alerts.iter().filter(|alert| group.judges(alert)).collect();
            judged.sort_by_key(|alert| (alert.created_at, alert.number));
            let days = settings.days(group.parameter.key);
            let text = match (judged.first(), days) {
                (None, _) => format!("No {} are open.", group.noun),
                (Some(oldest), days) => {
                    let mut text = format!(
                        "{} open; the oldest, #{}, opened {}.",
                        judged.len(),
                        oldest.number,
                        oldest.created_at.format("%Y-%m-%d")
                    );
                    if let Some(days) = days {
                        let limit = Duration::days(i64::from(days));
                        let late = judged
                            .iter()
                            .filter(|alert| finished_at - alert.created_at > limit)
                            .count();
                        text = format!("{text} {late} open longer than {}.", day_text(days));
                    }
                    text
                }
            };
            detail.push(fact(
                format!("open-{}", group.parameter.key.replace('_', "-")),
                &format!("Open {}", group.noun),
                text,
            ));
            for alert in judged {
                let state = match days {
                    Some(days)
                        if finished_at - alert.created_at > Duration::days(i64::from(days)) =>
                    {
                        format!("open longer than {}", day_text(days))
                    }
                    Some(_) => continue,
                    None => format!("open while {} is not set", group.parameter.label),
                };
                named.push(fact(
                    format!("{}-alert-{}", family.key(), alert.number),
                    &format!("Alert #{}", alert.number),
                    format!(
                        "Opened {}, {state}: {}.",
                        alert.created_at.format("%Y-%m-%d"),
                        alert.about
                    ),
                ));
            }
        }
    }
    let inputs = AlertInputs {
        feature: match feature {
            Ok(true) => Feature::On,
            Ok(false) => Feature::Off,
            Err(_) => Feature::Unread,
        },
        listed: listed.is_some(),
        groups,
    };
    let decided = outcome(&inputs, settings, finished_at);
    let mut blocking_keys: Vec<&'static str> = Vec::new();
    let mut waiting: Vec<String> = Vec::new();
    for (inputs, group) in inputs.groups.iter().zip(rule.groups) {
        if inputs.open > 0 && settings.days(group.parameter.key).is_none() {
            blocking_keys.push(group.parameter.key);
            waiting.push(format!(
                "{} is not set, and {} {} are open.",
                group.parameter.label, inputs.open, group.noun
            ));
        }
    }
    let judged = serde_json::to_value(&inputs).unwrap_or_default();
    // The result with the first `kept` named alerts, counting the rest in one fact.
    let keeping = |kept: usize| {
        let mut facts = detail.clone();
        facts.extend(named[..kept].iter().cloned());
        if kept < named.len() {
            facts.push(left_out(family, named.len() - kept));
        }
        let mut result = run::result(
            workspace,
            rule.rule,
            target.clone(),
            Evaluation {
                outcome: decided,
                gaps: gaps.clone(),
                facts,
                named: None,
            },
            started_at,
            finished_at,
        );
        if decided == Outcome::InsufficientEvidence && !waiting.is_empty() {
            result = result.undecided_for(
                blocking_keys.iter().copied(),
                vec![Observation {
                    key: "setting-missing".to_owned(),
                    label: "Setting not set".to_owned(),
                    detail: format!(
                        "The verdict depends on it: {} Set it on this test's page.",
                        waiting.join(" ")
                    ),
                    source: "Open Compliance test settings".to_owned(),
                    observed_at: finished_at,
                }],
            );
        }
        result
            .with_judged(judged.clone())
            .with_settings(settings.clone())
    };
    run::fitting(workspace, named.len(), keeping)
}

/// Every alert rule's result on one repository, in [`super::rules::ALERT_RULES`] order.
pub fn results(
    workspace: &str,
    target: &Target,
    facts: Result<&RepositoryFacts, Gap>,
    settings: &AlertSettings,
    started_at: DateTime<Utc>,
    finished_at: DateTime<Utc>,
) -> Vec<CheckResult> {
    RULES
        .iter()
        .zip(&settings.0)
        .map(|(rule, settings)| {
            result(
                workspace,
                rule,
                target.clone(),
                facts,
                settings,
                started_at,
                finished_at,
            )
        })
        .collect()
}

fn opened(record: &Value) -> Option<(u64, DateTime<Utc>)> {
    let number = record.get("number").and_then(Value::as_u64)?;
    let created_at = record
        .get("created_at")
        .and_then(Value::as_str)
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())?
        .with_timezone(&Utc);
    Some((number, created_at))
}

/// The severities GitHub documents for a Dependabot alert.
/// https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository
const DEPENDABOT_SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

fn text<'a>(record: &'a Value, pointer: &str) -> Option<&'a str> {
    record
        .pointer(pointer)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
}

/// The metadata the record keeps of an alert, each part GitHub showed, in order.
fn about(parts: &[Option<String>]) -> String {
    parts
        .iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>()
        .join("; ")
}

/// A Dependabot alert as GitHub lists it: its severity is the advisory's, or the vulnerability's
/// where the advisory shows none. A severity GitHub does not document makes the alert
/// unreadable.
/// https://docs.github.com/en/rest/dependabot/alerts#list-dependabot-alerts-for-a-repository
pub fn dependabot_alert(record: &Value) -> Option<Alert> {
    let (number, created_at) = opened(record)?;
    let kind = record
        .pointer("/security_advisory/severity")
        .and_then(Value::as_str)
        .or_else(|| {
            record
                .pointer("/security_vulnerability/severity")
                .and_then(Value::as_str)
        })
        .filter(|severity| DEPENDABOT_SEVERITIES.contains(severity))?;
    let package = text(record, "/dependency/package/name").map(|name| {
        match text(record, "/dependency/package/ecosystem") {
            Some(ecosystem) => format!("{name} ({ecosystem})"),
            None => name.to_owned(),
        }
    });
    Some(Alert {
        number,
        kind: kind.to_owned(),
        created_at,
        about: about(&[
            Some(kind.to_owned()),
            package,
            text(record, "/security_advisory/ghsa_id").map(str::to_owned),
            text(record, "/security_advisory/cve_id").map(str::to_owned),
        ]),
    })
}

/// The security severities GitHub documents for a code scanning alert's rule.
/// https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository
const SECURITY_SEVERITY_LEVELS: [&str; 4] = ["low", "medium", "high", "critical"];

/// A code scanning alert as GitHub lists it: its severity is its rule's security severity, which
/// an alert of a rule that is not a security rule does not have (absent or null). An alert
/// without its rule, or with a security severity GitHub does not document, makes the listing
/// unreadable.
/// https://docs.github.com/en/rest/code-scanning/code-scanning#list-code-scanning-alerts-for-a-repository
pub fn code_scanning_alert(record: &Value) -> Option<Alert> {
    let (number, created_at) = opened(record)?;
    let rule = record.get("rule").filter(|rule| rule.is_object())?;
    let kind = match rule.get("security_severity_level") {
        None | Some(Value::Null) => "none",
        Some(Value::String(severity)) if SECURITY_SEVERITY_LEVELS.contains(&severity.as_str()) => {
            severity.as_str()
        }
        Some(_) => return None,
    };
    Some(Alert {
        number,
        kind: kind.to_owned(),
        created_at,
        about: about(&[
            Some(kind.to_owned()),
            text(record, "/rule/id").map(|rule| format!("rule {rule}")),
            text(record, "/tool/name").map(str::to_owned),
        ]),
    })
}

/// A secret scanning alert as GitHub lists it: its number, the type of secret, whether GitHub
/// found the secret still valid, and when it opened. The secret itself is never read into the
/// alert. An alert without a type of secret makes the listing unreadable.
/// https://docs.github.com/en/rest/secret-scanning/secret-scanning#list-secret-scanning-alerts-for-a-repository
pub fn secret_scanning_alert(record: &Value) -> Option<Alert> {
    let (number, created_at) = opened(record)?;
    let kind = text(record, "/secret_type")?;
    Some(Alert {
        number,
        kind: kind.to_owned(),
        created_at,
        about: about(&[
            Some(kind.to_owned()),
            text(record, "/validity").map(|validity| format!("validity {validity}")),
        ]),
    })
}
