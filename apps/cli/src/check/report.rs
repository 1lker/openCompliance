//! The answer as text and as JSON. Names from the plan are printed without control characters:
//! they come from code nobody may have reviewed yet.

use std::fmt::Write as _;

use chrono::NaiveDate;
use serde_json::{Value, json};

use super::{
    fix::Fix,
    requirements::Requirement,
    server::Approved,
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
    pub fix: Fix,
}

impl Line {
    /// Whether an exception that has not ended covers it.
    pub fn is_excepted(&self) -> bool {
        self.exception.as_ref().is_some_and(|one| !one.ended)
    }

    /// How to repair it. What somebody has accepted needs no repair.
    pub fn repair(&self) -> Option<&Fix> {
        Some(&self.fix).filter(|fix| !self.is_excepted() && !fix.is_empty())
    }

    /// Whether the change brings the result or makes it worse.
    pub fn is_new(&self) -> bool {
        self.verdict != Verdict::InOrder && self.since == Since::New
    }

    /// Whether the change brings the result an exception covers, or makes it worse.
    fn outgrew_exception(&self) -> bool {
        self.is_excepted() && self.since == Since::New
    }
}

/// The exception of a finding. The finding keeps its result.
pub struct Excepted {
    by: By,
    ends: String,
    ended: bool,
}

/// Where an exception stands.
enum By {
    /// In the settings file.
    File { owner: String, reason: String },
    /// On the server, under this ID. Its owner and reason stay there.
    Server { id: String },
}

impl From<&Approved> for Excepted {
    fn from(approved: &Approved) -> Self {
        Self {
            by: By::Server {
                id: approved.id.clone(),
            },
            ends: approved.ends().date_naive().to_string(),
            ended: false,
        }
    }
}

impl Excepted {
    pub fn new(exception: &Exception, today: NaiveDate) -> Self {
        Self {
            by: By::File {
                owner: exception.owner.clone(),
                reason: exception.reason.clone(),
            },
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
    /// How many exceptions the server gave, when it was asked.
    pub server_exceptions: Option<usize>,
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

/// The text of a whole answer as a log takes it. The log of a GitHub job runs a line that begins
/// with `::command::`, blanks before it or not, and `##[command]` anywhere in a line, so none is
/// left, wherever it comes from.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands
pub fn printed(text: &str) -> String {
    let text = text.replace("##[", "## [");
    let lines = text.split('\n').map(|line| {
        let start = line.len() - line.trim_start().len();
        match line[start..].strip_prefix("::") {
            Some(rest) => format!("{}: :{rest}", &line[..start]),
            None => line.to_owned(),
        }
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// The texts of one language, and how an answer writes them.
pub struct Texts<'a> {
    pub messages: &'a Value,
    /// Writes our own words.
    pub own: fn(&str) -> String,
    /// Writes a value: a name or a setting of the plan, or what a person wrote.
    pub value: fn(&str) -> String,
}

impl<'a> Texts<'a> {
    /// The way a terminal and JSON take them.
    pub fn plain(messages: &'a Value) -> Self {
        Self {
            messages,
            own: str::to_owned,
            value: plain,
        }
    }

    /// The text `key` with its values in place, each looked at once: one that holds `{name}`
    /// itself stays as it is.
    pub fn fill(&self, key: &str, values: &[(&str, String)]) -> String {
        let mut rest = self.messages[key].as_str().unwrap_or(key);
        let mut text = String::new();
        while let Some(start) = rest.find('{') {
            let (before, open) = rest.split_at(start);
            text.push_str(&(self.own)(before));
            let end = open.find('}').map_or(open.len(), |end| end + 1);
            let (placeholder, after) = open.split_at(end);
            let name = placeholder.trim_matches(['{', '}']);
            match values.iter().find(|(known, _)| *known == name) {
                Some((_, value)) => text.push_str(&(self.value)(value)),
                None => text.push_str(&(self.own)(placeholder)),
            }
            rest = after;
        }
        text + &(self.own)(rest)
    }

    pub fn text(&self, key: &str) -> String {
        self.fill(key, &[])
    }

    pub fn reasons(&self, reasons: &[Reason]) -> String {
        let mut texts: Vec<String> = Vec::new();
        for reason in reasons {
            let text = self.fill(reason.key, &reason.values);
            if !texts.contains(&text) {
                texts.push(text);
            }
        }
        texts.join(" ")
    }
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

    /// Whether a finding makes the command fail.
    pub fn fails(&self, line: &Line) -> bool {
        let counts = line.since == Since::New || !self.only_new;
        !line.is_excepted()
            && match line.verdict {
                Verdict::Broken => counts || self.strict && !line.besides.is_empty(),
                Verdict::Undecided => counts && self.strict,
                Verdict::InOrder => false,
            }
    }

    pub fn of(&self, verdict: Verdict, since: Option<Since>) -> impl Iterator<Item = &Line> {
        self.lines.iter().filter(move |line| {
            line.verdict == verdict && since.is_none_or(|since| line.since == since)
        })
    }

    /// What stands above the findings: how many there are.
    pub fn head(&self, texts: &Texts) -> Vec<String> {
        let number = |key: &str, count: usize| texts.fill(key, &[("count", count.to_string())]);
        let mut head = vec![texts.fill(
            "checkSummary",
            &[
                ("broken", self.count(Verdict::Broken).to_string()),
                ("undecided", self.count(Verdict::Undecided).to_string()),
                ("inOrder", self.count(Verdict::InOrder).to_string()),
            ],
        )];
        let (new, repaired) = (self.brought(), self.repaired.len());
        let old = self.count(Verdict::Broken) - new;
        if new + old + repaired > 0 {
            head.push(texts.fill(
                "checkSince",
                &[
                    ("new", new.to_string()),
                    ("old", old.to_string()),
                    ("repaired", repaired.to_string()),
                ],
            ));
        }
        if self.only_new && old > 0 {
            head.push(number("checkOnlyNew", old));
        }
        let excepted = self.excepted();
        if excepted > 0 {
            head.push(number("checkExcepted", excepted));
        }
        head
    }

    /// What else is to be said of a finding: what is open beside the fault, and its exception.
    pub fn beside(&self, texts: &Texts, line: &Line) -> Vec<String> {
        let mut beside = Vec::new();
        if !line.besides.is_empty() {
            let reasons = texts.reasons(&line.besides);
            beside.push(format!("{} {reasons}", texts.text("checkBesides")));
        }
        if let Some(one) = &line.exception {
            let ends = ("ends", one.ends.clone());
            beside.push(match &one.by {
                By::Server { id } => {
                    texts.fill("checkExceptionServer", &[ends, ("id", id.clone())])
                }
                By::File { owner, reason } => {
                    let key = if one.ended {
                        "checkExceptionEnded"
                    } else {
                        "checkExceptionUntil"
                    };
                    let values = [ends, ("owner", owner.clone()), ("reason", reason.clone())];
                    texts.fill(key, &values)
                }
            });
            if line.outgrew_exception() {
                beside.push(texts.text("checkExceptionOutgrown"));
            }
        }
        beside
    }

    /// How to repair a finding, one text for each line.
    pub fn repair(texts: &Texts, line: &Line) -> Vec<String> {
        let Some(fix) = line.repair() else {
            return Vec::new();
        };
        let advice = [texts.text("checkFix"), fix.advice(texts)].join(" ");
        let code = fix.code().map(|code| format!("  {code}"));
        [advice.trim_end().to_owned()]
            .into_iter()
            .chain(code)
            .collect()
    }

    /// What stands below the findings: what was read, and what the answer does not cover.
    pub fn notes(&self, texts: &Texts) -> Vec<String> {
        let mut notes = vec![texts.fill(
            "checkRead",
            &[
                ("read", self.read.to_string()),
                ("resources", self.resources.to_string()),
            ],
        )];
        if self.left_out > 0 {
            let values = [("count", self.left_out.to_string())];
            notes.push(texts.fill("checkLeftOut", &values));
        }
        for one in &self.idle_exceptions {
            let key = if one.in_plan {
                "checkIdleException"
            } else {
                "checkNoSuchResource"
            };
            let values = [("test", one.test.clone()), ("address", one.address.clone())];
            notes.push(texts.fill(key, &values));
        }
        let values = [("settings", self.in_force())];
        notes.push(texts.fill("checkSettingsUsed", &values));
        if let Some(file) = &self.unused_settings {
            let values = [("file", file.clone())];
            notes.push(texts.fill("checkSettingsUnused", &values));
        }
        if self.other_code {
            notes.push(texts.text("checkOtherCode"));
        }
        if !self.states_complete {
            notes.push(texts.text("checkMayBePartial"));
        }
        notes.push(texts.text("checkNotProof"));
        notes
    }

    pub fn text(&self, texts: &Texts) -> String {
        let named = |title: &str, test: &str| {
            let values = [("title", title.to_owned()), ("test", test.to_owned())];
            texts.fill("checkTest", &values)
        };
        let mut text = self.head(texts).join("\n") + "\n";
        for (verdict, since, heading) in [
            (Verdict::Broken, Some(Since::New), "checkBrokenNew"),
            (Verdict::Broken, Some(Since::Before), "checkBrokenBefore"),
            (Verdict::Undecided, None, "checkUndecided"),
        ] {
            let mut lines = self.of(verdict, since).peekable();
            if lines.peek().is_some() {
                let _ = write!(text, "\n{}\n", texts.text(heading));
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
                    texts.reasons(&line.reasons),
                    named(&line.title, line.rule),
                    self.requirements(texts, &line.requirements),
                );
                for beside in self.beside(texts, line) {
                    let _ = writeln!(text, "    {beside}");
                }
                for repair in Self::repair(texts, line) {
                    let _ = writeln!(text, "    {repair}");
                }
            }
        }
        if !self.repaired.is_empty() {
            let _ = write!(text, "\n{}\n\n", texts.text("checkRepaired"));
            for line in &self.repaired {
                let address = plain(&line.address);
                let _ = writeln!(text, "  {address}\n    {}", named(&line.title, &line.rule));
            }
        }
        text + "\n" + &self.notes(texts).join("\n")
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
        if let Some(count) = self.server_exceptions {
            let _ = write!(settings, ", server exceptions = {count}");
        }
        settings
    }

    pub fn requirements(&self, texts: &Texts, requirements: &[Requirement]) -> String {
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
            text.push_str(&texts.fill(
                "checkMoreFrameworks",
                &[("count", (requirements.len() - shown).to_string())],
            ));
        }
        text
    }

    pub fn json(&self, texts: &Texts) -> Value {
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
                "serverExceptions": self.server_exceptions,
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
                "reason": texts.reasons(&line.reasons),
                "undecidedBesides": (!line.besides.is_empty())
                    .then(|| texts.reasons(&line.besides)),
                "fix": line.repair().map(|fix| json!({
                    "code": Some(fix.code().collect::<Vec<_>>().join("\n")).filter(|code| !code.is_empty()),
                    "advice": Some(fix.advice(texts)).filter(|advice| !advice.is_empty()),
                })),
                "exception": line.exception.as_ref().map(|one| {
                    let (owner, reason, id) = match &one.by {
                        By::File { owner, reason } => (Some(owner), Some(reason), None),
                        By::Server { id } => (None, None, Some(id)),
                    };
                    json!({
                        "owner": owner.map(|owner| plain(owner)),
                        "reason": reason.map(|reason| plain(reason)),
                        "serverId": id.map(|id| plain(id)),
                        "ends": one.ends,
                        "ended": one.ended,
                        "newOrWorse": line.outgrew_exception(),
                    })
                }),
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
