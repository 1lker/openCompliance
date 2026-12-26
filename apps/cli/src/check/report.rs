//! The answer as text and as JSON. Names from the plan are printed without control characters:
//! they come from code nobody may have reviewed yet.

use std::fmt::Write as _;

use serde_json::{Value, json};

use super::{
    requirements::Requirement,
    verdict::{Reason, Verdict},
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
    pub reasons: Vec<Reason>,
    pub requirements: Vec<Requirement>,
}

pub struct Report {
    pub lines: Vec<Line>,
    /// The tests left out because no chosen framework asks for them.
    pub left_out: usize,
    /// The resources of the plan, and how many of them a test reads.
    pub resources: usize,
    pub read: usize,
    /// Whether the plan says that it covers everything.
    pub states_complete: bool,
    /// Whether the code beside the plan was left unread, because it is other code.
    pub other_code: bool,
    pub every_framework: bool,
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
    reasons
        .iter()
        .map(|reason| fill(messages, reason.key, &reason.values))
        .collect::<Vec<_>>()
        .join(" ")
}

impl Report {
    pub fn count(&self, verdict: Verdict) -> usize {
        self.lines
            .iter()
            .filter(|line| line.verdict == verdict)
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
        for (verdict, heading) in [
            (Verdict::Broken, "checkBroken"),
            (Verdict::Undecided, "checkUndecided"),
        ] {
            let mut lines = self
                .lines
                .iter()
                .filter(|line| line.verdict == verdict)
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
                    fill(messages, "checkTest", &[("title", line.title.clone())]),
                    self.requirements(messages, &line.requirements),
                );
                if !line.changes {
                    let _ = writeln!(text, "    {}", number("checkNotChanged", 0));
                }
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
        if self.other_code {
            let _ = write!(text, "\n{}", number("checkOtherCode", 0));
        }
        if !self.states_complete {
            let _ = write!(text, "\n{}", number("checkMayBePartial", 0));
        }
        let _ = write!(text, "\n{}", number("checkNotProof", 0));
        text
    }

    fn requirements(&self, messages: &Value, requirements: &[Requirement]) -> String {
        let shown = if self.every_framework {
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
            "testsLeftOut": self.left_out,
            "resourcesRead": self.read,
            "resourcesInPlan": self.resources,
            "planStatesComplete": self.states_complete,
            "codeFitsPlan": !self.other_code,
            "findings": self.lines.iter().map(|line| json!({
                "test": line.rule,
                "title": line.title,
                "address": plain(&line.address),
                "place": line.place.as_deref().map(plain),
                "changedByPlan": line.changes,
                "result": line.verdict.code(),
                "reason": reasons(messages, &line.reasons),
                "requirements": line.requirements.iter().map(|requirement| json!({
                    "framework": requirement.framework,
                    "edition": requirement.edition,
                    "ids": requirement.ids,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }
}
