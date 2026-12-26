//! The answer for a pull request: the summary of a job in Markdown, the annotations GitHub shows
//! beside the code, and SARIF for code scanning. Names and texts of the plan come from code
//! nobody may have reviewed yet, so each format escapes them in its own way.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    report::{Line, Report, Texts, plain},
    rules::RULES,
    verdict::{Since, Verdict},
};

/// The most rows of one table of the summary.
const MAX_ROWS: usize = 100;
/// The most bytes of all its rows, and of the notes below them. GitHub shows nothing of a summary
/// above 1 MiB.
/// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#step-isolation-and-limits
const MAX_ROW_BYTES: usize = 640 * 1024;
const MAX_NOTE_BYTES: usize = 256 * 1024;
/// What SARIF names for a finding that has no place in the code: a result without a place makes
/// GitHub refuse the whole file.
const NO_PLACE: (&str, u32) = ("plan.json", 1);

/// What the tests read in the code, and how to record an exception.
const GUIDE: &str =
    "https://github.com/1lker/openCompliance/blob/main/docs/cli.md#check-a-terraform-plan";

/// The tables of the summary, those that need somebody first. The last two are folded.
const TABLES: [(Verdict, Option<Since>, &str, bool); 3] = [
    (Verdict::Broken, Some(Since::New), "checkBrokenNew", false),
    (
        Verdict::Broken,
        Some(Since::Before),
        "checkBrokenBefore",
        true,
    ),
    (Verdict::Undecided, None, "checkUndecided", true),
];

/// The name of a finding where GitHub shows nothing else of it. A test is named after what is in
/// order, so its name alone would read as good news.
fn headline(texts: &Texts, line: &Line) -> String {
    let key = match line.verdict {
        Verdict::Undecided => "checkTitleUndecided",
        _ => "checkTitleBroken",
    };
    texts.fill(key, &[("test", line.title.clone())])
}

/// The rule of a finding in SARIF. An open question has one of its own: GitHub names a finding
/// after its rule, and somebody who dismisses the question must not dismiss a later fault with it.
fn rule_id(line: &Line) -> String {
    match line.verdict {
        Verdict::Undecided => format!("{}/undecided", line.rule),
        _ => line.rule.to_owned(),
    }
}

/// What tells a finding from every other one, on whatever line of whichever file it stands.
fn fingerprint(line: &Line) -> String {
    Sha256::digest(format!("{} {}", rule_id(line), line.address))
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Our own words in Markdown.
fn words(text: &str) -> String {
    let mut words = String::new();
    for char in text.chars() {
        if matches!(
            char,
            '\\' | '`' | '*' | '_' | '<' | '>' | '[' | ']' | '|' | '#' | '~'
        ) {
            words.push('\\');
        }
        words.push(char);
    }
    words
}

/// A name or another value in Markdown. It stands as code, where neither a link nor a tag nor a
/// mention is made of it, between more backticks than it holds in a row. A bar would end the cell
/// of a table even there, so another sign stands for it. Words and numbers need no code.
fn code(value: &str) -> String {
    let value = plain(value).replace('|', "\u{a6}");
    let harmless = |char: char| char.is_alphanumeric() || matches!(char, ' ' | ',');
    if value.chars().all(harmless) {
        return value;
    }
    let longest = value.split(|char| char != '`').map(str::len).max();
    let fence = "`".repeat(longest.unwrap_or_default() + 1);
    // The blanks are not shown. They keep a backtick at either end apart from the fence.
    format!("{fence} {value} {fence}")
}

/// The first of `rows` that still have room, and how many are left out.
fn fit(rows: impl ExactSizeIterator<Item = String>, room: &mut usize) -> (Vec<String>, usize) {
    let all = rows.len();
    let mut fitting = Vec::new();
    for row in rows.take(MAX_ROWS) {
        let Some(rest) = room.checked_sub(row.len()) else {
            break;
        };
        *room = rest;
        fitting.push(row);
    }
    let left_out = all - fitting.len();
    (fitting, left_out)
}

/// Text in a message of SARIF, where brackets make a link.
/// https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html#_Toc34317468
fn unlinked(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('[', "\\[")
        .replace(']', "\\]")
}

/// Text in a workflow command, which ends at a line break. A property ends at a comma too.
/// https://github.com/actions/toolkit/blob/main/packages/core/src/command.ts
fn escaped(text: &str, property: bool) -> String {
    let text = plain(text).replace("##[", "## [").replace('%', "%25");
    if property {
        text.replace(':', "%3A").replace(',', "%2C")
    } else {
        text
    }
}

/// `path/main.tf:12` as its two parts.
fn split(place: &str) -> Option<(&str, u32)> {
    let (file, line) = place.rsplit_once(':')?;
    Some((file, line.parse().ok()?))
}

/// A path as a relative URI reference: every byte but letters, digits and a few signs in percent.
fn uri(path: &str) -> String {
    path.bytes()
        .map(|byte| match byte {
            b'/' | b'-' | b'_' | b'.' | b'~' => char::from(byte).to_string(),
            byte if byte.is_ascii_alphanumeric() => char::from(byte).to_string(),
            byte => format!("%{byte:02X}"),
        })
        .collect()
}

impl Report {
    /// The summary of a job, in Markdown.
    pub fn markdown(&self, messages: &Value) -> String {
        let texts = Texts {
            messages,
            own: words,
            value: code,
        };
        let more = |count: usize| texts.fill("checkMore", &[("count", count.to_string())]);
        let mut parts = vec![format!("## {}", texts.text("checkHeading"))];
        parts.extend(self.head(&texts));
        let mut room = MAX_ROW_BYTES;
        let mut table = |lines: &[&Line]| {
            let (rows, left_out) = fit(
                lines.iter().map(|line| {
                    let place = line.place.as_deref();
                    let place = place.map(|place| format!("<br>{}", code(place)));
                    let mut why = vec![texts.reasons(&line.reasons)];
                    why.extend(self.beside(&texts, line));
                    if let Some(fix) = line.repair() {
                        let advice = [texts.text("checkFix"), fix.advice(&texts)].join(" ");
                        why.push(advice);
                        why.extend(fix.code().map(|line| {
                            // Blanks at the start of a line are not shown.
                            let text = line.trim_start();
                            "&nbsp;".repeat(line.len() - text.len()) + &code(text)
                        }));
                    }
                    format!(
                        "| {}{} | {} | {} {}<br>{} |",
                        code(&line.address),
                        place.unwrap_or_default(),
                        why.join("<br>"),
                        words(&line.title),
                        code(line.rule),
                        self.requirements(&texts, &line.requirements),
                    )
                }),
                &mut room,
            );
            let mut table = format!(
                "| {} | {} | {} |\n| --- | --- | --- |\n{}",
                texts.text("checkResource"),
                texts.text("checkWhy"),
                texts.text("checkRequirement"),
                rows.join("\n"),
            );
            if left_out > 0 {
                table.push_str("\n\n");
                table.push_str(&more(left_out));
            }
            table
        };
        for (verdict, since, heading, folded) in TABLES {
            let lines: Vec<&Line> = self.of(verdict, since).collect();
            if lines.is_empty() {
                continue;
            }
            let (heading, table) = (texts.text(heading), table(&lines));
            parts.push(if folded {
                let count = lines.len();
                format!("<details><summary>{heading} ({count})</summary>\n\n{table}\n\n</details>")
            } else {
                format!("### {heading}\n\n{table}")
            });
        }
        if !self.repaired.is_empty() {
            let rows = self.repaired.iter();
            let rows =
                rows.map(|line| format!("- {}, {}", code(&line.address), words(&line.title)));
            let (mut rows, left_out) = fit(rows, &mut room);
            if left_out > 0 {
                rows.push(format!("- {}", more(left_out)));
            }
            parts.push(format!("### {}", texts.text("checkRepaired")));
            parts.push(rows.join("\n"));
        }
        // The last note, which says what the answer is no proof of, is never left out.
        let mut notes = self.notes(&texts);
        let last = notes.pop();
        let (notes, left_out) = fit(notes.into_iter(), &mut { MAX_NOTE_BYTES });
        parts.extend(notes);
        parts.extend((left_out > 0).then(|| more(left_out)));
        parts.extend(last);
        parts.join("\n\n") + "\n"
    }

    /// Workflow commands that show each finding beside its line of code. GitHub shows ten of each
    /// level for a step, so what fails comes first.
    pub fn annotations(&self, texts: &Texts) -> String {
        let mut lines: Vec<&Line> = self.open().collect();
        // GitHub shows only the first ten of a level, so what matters most stands first.
        lines.sort_by_key(|line| {
            (
                !self.fails(line),
                line.verdict != Verdict::Broken,
                line.since != Since::New,
            )
        });
        let commands = lines.iter().map(|line| {
            let level = match self.level(line) {
                "note" => "notice",
                level => level,
            };
            let place = line.place.as_deref().and_then(split);
            let place =
                place.map(|(file, line)| format!("file={},line={line},", escaped(file, true)));
            let title = escaped(&headline(texts, line), true);
            let why = format!("{}: {}", line.address, texts.reasons(&line.reasons));
            let mut text = vec![escaped(&why, false)];
            let repair = Self::repair(texts, line);
            text.extend(repair.iter().map(|line| escaped(line, false)));
            format!(
                "::{level} {}title={title}::{}",
                place.unwrap_or_default(),
                // A line break, as a command writes it.
                text.join("%0A")
            )
        });
        commands.collect::<Vec<_>>().join("\n")
    }

    /// SARIF 2.1.0, as far as GitHub code scanning reads it.
    /// https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support-for-code-scanning
    pub fn sarif(&self, texts: &Texts) -> Value {
        let mut rules: Vec<&Line> = Vec::new();
        for line in self.open() {
            if !rules.iter().any(|known| rule_id(known) == rule_id(line)) {
                rules.push(line);
            }
        }
        rules.sort_by_key(|line| {
            (
                RULES.iter().position(|rule| *rule == line.rule),
                line.verdict != Verdict::Broken,
            )
        });
        json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": "Open Compliance",
                    "semanticVersion": crate::VERSION,
                    "informationUri": "https://github.com/1lker/openCompliance",
                    "rules": rules.iter().map(|line| {
                        let title = headline(texts, line);
                        let help = [
                            self.requirements(texts, &line.requirements),
                            texts.fill("checkGuide", &[("link", GUIDE.to_owned())]),
                        ];
                        json!({
                            "id": rule_id(line),
                            "shortDescription": {"text": title},
                            "fullDescription": {"text": title},
                            "help": {"text": help.join("\n\n")},
                            "helpUri": GUIDE,
                        })
                    }).collect::<Vec<_>>(),
                }},
                "results": self.open().map(|line| {
                    let (file, start) = line.place.as_deref().and_then(split).unwrap_or(NO_PLACE);
                    let mut why = texts.reasons(&line.reasons);
                    if line.place.is_none() {
                        why = format!("{why} {}", texts.text("checkNoLine"));
                    }
                    let mut message = vec![format!("{}: {why}", plain(&line.address))];
                    message.extend(Self::repair(texts, line));
                    let mut result = json!({
                        "ruleId": rule_id(line),
                        "level": self.level(line),
                        "message": {
                            "text": unlinked(&message.join("\n")),
                        },
                        "baselineState": match line.since {
                            Since::New => "new",
                            Since::Before => "unchanged",
                        },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri(file)},
                                "region": {"startLine": start},
                            },
                            "logicalLocations": [{
                                "fullyQualifiedName": plain(&line.address),
                                "kind": "resource",
                            }],
                        }],
                        "partialFingerprints": {
                            "resource/v1": format!("{} {}", rule_id(line), plain(&line.address)),
                            // The only one GitHub reads. Without it GitHub takes the text of the
                            // line, which all resources of one `for_each` share.
                            "primaryLocationLineHash": fingerprint(line),
                        },
                    });
                    if line.is_excepted() {
                        result["suppressions"] = json!([{
                            "kind": "external",
                            "status": "accepted",
                            "justification": self.beside(texts, line).join(" "),
                        }]);
                    }
                    result
                }).collect::<Vec<_>>(),
            }],
        })
    }

    /// An error fails the check, and a note is covered by an exception.
    fn level(&self, line: &Line) -> &'static str {
        if self.fails(line) {
            "error"
        } else if line.is_excepted() {
            "note"
        } else {
            "warning"
        }
    }

    /// The findings that are not in order.
    fn open(&self) -> impl Iterator<Item = &Line> {
        self.lines
            .iter()
            .filter(|line| line.verdict != Verdict::InOrder)
    }
}
