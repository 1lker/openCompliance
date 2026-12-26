//! The answer as text and as JSON. Names from the plan are printed without control characters:
//! they come from code nobody may have reviewed yet.

use std::fmt::Write as _;

use chrono::NaiveDate;
use serde_json::{Value, json};

use super::{
    requirements::Requirement,
    settings::Exception,
    verdict::{Reason, Since, Verdict},
};

/// How many frameworks a finding names in the text when none was chosen.
const NAMED_FRAMEWORKS: usize = 3;

/// One finding with everything a reader needs beside it.
pub struct Line {
    pub rule: &'static str,
    pub title: String,
    pub address: String,
    pub place: Option<String>,
    pub changes: bool,
    pub verdict: Verdict,
    pub since: Since,
    pub reasons: Vec<Reason>,
    /// What cannot be told beside a fault, and was not so before.
    pub besides: Vec<Reason>,
    pub requirements: Vec<Requirement>,
    pub exception: Option<Excepted>,
}

impl Line {
    /// Whether an exception that has not ended covers it.
    pub fn is_excepted(&self) -> bool {
        self.exception.as_ref().is_some_and(|one| !one.ended)
    }

    /// Whether the change brings the result an exception covers, or makes it worse.
    fn outgrew_exception(&self) -> bool {
        self.is_excepted() && self.since == Since::New
    }
}

/// The exception of a finding. The finding keeps its result.
pub struct Excepted {
    owner: String,
    reason: String,
    ends: String,
    ended: bool,
}

impl Excepted {
    pub fn new(exception: &Exception, today: NaiveDate) -> Self {
        Self {
            owner: exception.owner.clone(),
            reason: exception.reason.clone(),
            ends: exception
                .ends()
                .map(|ends| ends.to_string())
                .unwrap_or_default(),
            ended: exception.ended(today),
        }
    }
}

/// A fault that is gone after the change.
pub struct Repaired {
    pub rule: String,
    pub title: String,
    pub address: String,
}

pub struct Report {
    /// Whether a fault from before the change does not make the command fail.
    pub only_new: bool,
    /// Whether what cannot be decided makes it fail.
    pub strict: bool,
    pub backup_days: u16,
    /// The chosen frameworks, none for all of them.
    pub frameworks: Vec<String>,
    pub lines: Vec<Line>,
    pub repaired: Vec<Repaired>,
    /// The tests left out because no chosen framework asks for them.
    pub left_out: usize,
    /// The resources of the plan, and how many of them a test reads.
    pub resources: usize,
    pub read: usize,
    /// Whether the plan says that it covers everything.
    pub states_complete: bool,
    /// Whether the code beside the plan was left unread, because it is other code.
    pub other_code: bool,
    /// The settings file that was used.
    pub settings: Option<String>,
    /// One further up, which that file replaces.
    pub unused_settings: Option<String>,
    pub idle_exceptions: Vec<Idle>,
}

/// An exception that covers no finding.
pub struct Idle {
    pub test: String,
    pub address: String,
    /// Whether the plan holds a resource with that address.
    pub in_plan: bool,
}

/// Leaves out what a terminal does not show as it is: control characters, and the invisible ones
/// that change the direction of a text or hide in it.
pub fn plain(text: &str) -> String {
    text.replace(
        |char: char| {
            char.is_control()
                || matches!(char, '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}' | '\u{feff}')
        },
        "",
    )
}

fn fill(messages: &Value, key: &str, values: &[(&str, String)]) -> String {
    let mut text = messages[key].as_str().unwrap_or(key).to_owned();
    for (name, value) in values {
        text = text.replace(&format!("{{{name}}}"), &plain(value));
    }
    text
}

fn reasons(messages: &Value, reasons: &[Reason]) -> String {
    let mut texts: Vec<String> = Vec::new();
    for reason in reasons {
        let text = fill(messages, reason.key, &reason.values);
        if !texts.contains(&text) {
            texts.push(text);
        }
    }
    texts.join(" ")
}

impl Report {
    pub fn count(&self, verdict: Verdict) -> usize {
        self.lines
            .iter()
            .filter(|line| line.verdict == verdict)
            .count()
    }

    /// The results an exception covers.
    fn excepted(&self) -> usize {
        self.lines.iter().filter(|line| line.is_excepted()).count()
    }

    /// The broken results that this change brings.
    fn brought(&self) -> usize {
        self.lines
            .iter()
            .filter(|line| line.verdict == Verdict::Broken && line.since == Since::New)
            .count()
    }

    pub fn text(&self, messages: &Value) -> String {
        let number = |key: &str, count: usize| fill(messages, key, &[("count", count.to_string())]);
        let mut text = format!(
            "{}\n",
            fill(
                messages,
                "checkSummary",
                &[
                    ("broken", self.count(Verdict::Broken).to_string()),
                    ("undecided", self.count(Verdict::Undecided).to_string()),
                    ("inOrder", self.count(Verdict::InOrder).to_string()),
                ]
            )
        );
        let (new, repaired) = (self.brought(), self.repaired.len());
        let old = self.count(Verdict::Broken) - new;
        if new + old + repaired > 0 {
            let _ = writeln!(
                text,
                "{}",
                fill(
                    messages,
                    "checkSince",
                    &[
                        ("new", new.to_string()),
                        ("old", old.to_string()),
                        ("repaired", repaired.to_string()),
                    ]
                )
            );
        }
        if self.only_new && old > 0 {
            let _ = writeln!(text, "{}", number("checkOnlyNew", old));
        }
        let excepted = self.excepted();
        if excepted > 0 {
            let _ = writeln!(text, "{}", number("checkExcepted", excepted));
        }
        for (verdict, since, heading) in [
            (Verdict::Broken, Some(Since::New), "checkBrokenNew"),
            (Verdict::Broken, Some(Since::Before), "checkBrokenBefore"),
            (Verdict::Undecided, None, "checkUndecided"),
        ] {
            let mut lines = self
                .lines
                .iter()
                .filter(|line| {
                    line.verdict == verdict && since.is_none_or(|since| line.since == since)
                })
                .peekable();
            if lines.peek().is_some() {
                let _ = write!(text, "\n{}\n", number(heading, 0));
            }
            for line in lines {
                let place = line
                    .place
                    .as_deref()
                    .map(|place| format!(" ({})", plain(place)))
                    .unwrap_or_default();
                let _ = write!(
                    text,
                    "\n  {}{place}\n    {}\n    {}\n    {}\n",
                    plain(&line.address),
                    reasons(messages, &line.reasons),
                    fill(
                        messages,
                        "checkTest",
                        &[
                            ("title", line.title.clone()),
                            ("test", line.rule.to_owned())
                        ]
                    ),
                    self.requirements(messages, &line.requirements),
                );
                if !line.besides.is_empty() {
                    let values = [("reasons", reasons(messages, &line.besides))];
                    let _ = writeln!(text, "    {}", fill(messages, "checkBesides", &values));
                }
                if let Some(one) = &line.exception {
                    let key = if one.ended {
                        "checkExceptionEnded"
                    } else {
                        "checkExceptionUntil"
                    };
                    let values = [
                        ("ends", one.ends.clone()),
                        ("owner", one.owner.clone()),
                        ("reason", one.reason.clone()),
                    ];
                    let _ = writeln!(text, "    {}", fill(messages, key, &values));
                    if line.outgrew_exception() {
                        let _ = writeln!(text, "    {}", number("checkExceptionOutgrown", 0));
                    }
                }
            }
        }
        if !self.repaired.is_empty() {
            let _ = write!(text, "\n{}\n\n", number("checkRepaired", 0));
            for line in &self.repaired {
                let _ = writeln!(
                    text,
                    "  {}\n    {}",
                    plain(&line.address),
                    fill(
                        messages,
                        "checkTest",
                        &[("title", line.title.clone()), ("test", line.rule.clone())]
                    )
                );
            }
        }
        let _ = write!(
            text,
            "\n{}",
            fill(
                messages,
                "checkRead",
                &[
                    ("read", self.read.to_string()),
                    ("resources", self.resources.to_string())
                ]
            )
        );
        if self.left_out > 0 {
            let _ = write!(text, "\n{}", number("checkLeftOut", self.left_out));
        }
        for one in &self.idle_exceptions {
            let key = if one.in_plan {
                "checkIdleException"
            } else {
                "checkNoSuchResource"
            };
            let values = [("test", one.test.clone()), ("address", one.address.clone())];
            let _ = write!(text, "\n{}", fill(messages, key, &values));
        }
        let values = [("settings", self.in_force())];
        let _ = write!(text, "\n{}", fill(messages, "checkSettingsUsed", &values));
        if let Some(file) = &self.unused_settings {
            let values = [("file", file.clone())];
            let _ = write!(text, "\n{}", fill(messages, "checkSettingsUnused", &values));
        }
        if self.other_code {
            let _ = write!(text, "\n{}", number("checkOtherCode", 0));
        }
        if !self.states_complete {
            let _ = write!(text, "\n{}", number("checkMayBePartial", 0));
        }
        let _ = write!(text, "\n{}", number("checkNotProof", 0));
        text
    }

    /// The settings in force, as the settings file writes them, and the file they are from.
    fn in_force(&self) -> String {
        let mut settings = format!(
            "strict = {}, only-new = {}, backup-days = {}",
            self.strict, self.only_new, self.backup_days
        );
        if !self.frameworks.is_empty() {
            let _ = write!(settings, ", frameworks = {}", self.frameworks.join(" "));
        }
        if let Some(file) = &self.settings {
            let _ = write!(settings, " ({file})");
        }
        settings
    }

    fn requirements(&self, messages: &Value, requirements: &[Requirement]) -> String {
        let shown = if self.frameworks.is_empty() {
            NAMED_FRAMEWORKS.min(requirements.len())
        } else {
            requirements.len()
        };
        let mut text = requirements[..shown]
            .iter()
            .map(|requirement| format!("{} {}", requirement.name(), requirement.ids.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        if requirements.len() > shown {
            text.push_str(&fill(
                messages,
                "checkMoreFrameworks",
                &[("count", (requirements.len() - shown).to_string())],
            ));
        }
        text
    }

    pub fn json(&self, messages: &Value) -> Value {
        json!({
            "broken": self.count(Verdict::Broken),
            "undecided": self.count(Verdict::Undecided),
            "inOrder": self.count(Verdict::InOrder),
            "brokenByThisChange": self.brought(),
            "repairedByThisChange": self.repaired.len(),
            "excepted": self.excepted(),
            "testsLeftOut": self.left_out,
            "resourcesRead": self.read,
            "resourcesInPlan": self.resources,
            "planStatesComplete": self.states_complete,
            "codeFitsPlan": !self.other_code,
            "settings": {
                "file": self.settings.as_deref().map(plain),
                "unusedFile": self.unused_settings.as_deref().map(plain),
                "strict": self.strict,
                "onlyNew": self.only_new,
                "backupDays": self.backup_days,
                "frameworks": self.frameworks,
            },
            "idleExceptions": self.idle_exceptions.iter().map(|one| json!({
                "test": one.test,
                "address": plain(&one.address),
                "inPlan": one.in_plan,
            })).collect::<Vec<_>>(),
            "findings": self.lines.iter().map(|line| json!({
                "test": line.rule,
                "title": line.title,
                "address": plain(&line.address),
                "place": line.place.as_deref().map(plain),
                "changedByPlan": line.changes,
                "result": line.verdict.code(),
                "since": (line.verdict != Verdict::InOrder).then(|| line.since.code()),
                "reason": reasons(messages, &line.reasons),
                "undecidedBesides": (!line.besides.is_empty())
                    .then(|| reasons(messages, &line.besides)),
                "exception": line.exception.as_ref().map(|one| json!({
                    "owner": plain(&one.owner),
                    "reason": plain(&one.reason),
                    "ends": one.ends,
                    "ended": one.ended,
                    "newOrWorse": line.outgrew_exception(),
                })),
                "requirements": line.requirements.iter().map(|requirement| json!({
                    "framework": requirement.framework,
                    "edition": requirement.edition,
                    "ids": requirement.ids,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "repaired": self.repaired.iter().map(|line| json!({
                "test": line.rule,
                "title": line.title,
                "address": plain(&line.address),
            })).collect::<Vec<_>>(),
        })
    }
}
