//! `summary.pdf` of a handoff package: what the package holds, for a person who opens it. It is
//! written from `handoff.json` alone, after every redaction and withdrawal, so it can name nothing
//! that file does not.

use std::{collections::BTreeMap, fmt::Write as _};

use chrono::{DateTime, Days, NaiveDate, Utc};
use serde_json::Value;

use crate::{
    AppError,
    control_register::policies::pdf::{self, Report},
    handoff_package::{format::HANDOFF_FILE, manifest::EngagementHeader},
};

/// Rows a list shows; the rest are read in `handoff.json`.
const ROWS_MAX: usize = 500;
/// Characters of one text a table cell shows.
const CELL_MAX: usize = 400;

/// What the summary says besides the records of `handoff.json`.
pub(super) struct Facts<'a> {
    pub engagement: &'a EngagementHeader,
    pub exported_at: DateTime<Utc>,
    pub exported_by: &'a str,
    /// Names the selected records the package does not carry.
    pub not_included: Option<&'a str>,
}

/// One list of `handoff.json` as a table: its key, heading and columns.
struct Table {
    key: &'static str,
    heading: &'static str,
    columns: &'static [(&'static str, Column)],
}

/// How a cell is read from a record. The text is a JSON pointer into it.
#[derive(Clone, Copy)]
enum Column {
    Text(&'static str),
    /// A stored code, such as `follow_up_requested`, as words.
    Words(&'static str),
    Day(&'static str),
}

use Column::{Day, Text, Words};

/// The lists shown after the checks, in the order of the engagement screen.
const TABLES: &[Table] = &[
    Table {
        key: "documentVersions",
        heading: "Documents",
        columns: &[
            ("Document", Text("/documentTitle")),
            ("Version", Text("/version")),
            ("Evidence date", Day("/evidenceOn")),
            ("File", Text("/file")),
        ],
    },
    Table {
        key: "manualEvidence",
        heading: "Manual evidence",
        columns: &[
            ("Evidence", Text("/evidence/title")),
            ("Evidence date", Day("/evidence/evidenceOn")),
            ("Reference", Text("/evidence/documentReference")),
        ],
    },
    Table {
        key: "prowlerEvidence",
        heading: "Prowler findings",
        columns: &[
            ("Check", Text("/evidence/checkId")),
            ("Resource", Text("/evidence/resourceId")),
            ("Result", Words("/evidence/reportedVerdict")),
            ("Observed", Day("/evidence/observedAt")),
        ],
    },
    Table {
        key: "controls",
        heading: "Controls",
        columns: &[
            ("Control", Text("/title")),
            ("Owner", Text("/owner/displayName")),
            ("Revision", Text("/revision")),
            ("File", Text("/file")),
        ],
    },
    Table {
        key: "policies",
        heading: "Policies",
        columns: &[
            ("Policy", Text("/title")),
            ("Revision", Text("/revision")),
            ("Effective from", Day("/effectiveFrom")),
            ("File", Text("/file")),
        ],
    },
    Table {
        key: "policyRosters",
        heading: "Policy acknowledgements",
        columns: &[
            ("Policy", Text("/policyTitle")),
            ("Revision", Text("/revision")),
            ("As of", Day("/asOfOn")),
            ("File", Text("/csvFile")),
        ],
    },
    Table {
        key: "risks",
        heading: "Risks",
        columns: &[
            ("Risk", Text("/title")),
            ("Likelihood", Words("/likelihood")),
            ("Impact", Words("/impact")),
            ("Treatment", Words("/treatment")),
        ],
    },
    Table {
        key: "riskSnapshots",
        heading: "Risk snapshots",
        columns: &[
            ("Snapshot", Text("/title")),
            ("Taken on", Day("/capturedOn")),
            ("Risks", Text("/riskCount")),
        ],
    },
    Table {
        key: "records",
        heading: "Vendors, incidents, changes and vulnerabilities",
        columns: &[
            ("Record", Text("/title")),
            ("Kind", Words("/kind")),
            ("File", Text("/file")),
        ],
    },
    Table {
        key: "governanceRecords",
        heading: "Governance records",
        columns: &[
            ("Record", Text("/title")),
            ("Kind", Words("/kind")),
            ("Revision", Text("/revision")),
        ],
    },
    Table {
        key: "internalAudits",
        heading: "Internal audits",
        columns: &[
            ("Internal audit", Text("/title")),
            ("Status", Words("/status")),
            ("Audit date", Day("/auditDate")),
        ],
    },
    Table {
        key: "managementReviews",
        heading: "Management reviews",
        columns: &[
            ("Management review", Text("/title")),
            ("Status", Words("/status")),
            ("Review date", Day("/reviewDate")),
        ],
    },
    Table {
        key: "nonconformities",
        heading: "Nonconformities and corrective actions",
        columns: &[
            ("Nonconformity", Text("/title")),
            ("Severity", Words("/severity")),
            ("Status", Words("/status")),
            ("Due", Day("/dueOn")),
        ],
    },
    Table {
        key: "populations",
        heading: "Populations and samples",
        columns: &[
            ("Population", Words("/kind")),
            ("Source", Text("/sourceLabel")),
            ("Rows", Text("/rowCount")),
            ("Sampled", Text("/sampleCount")),
            ("File", Text("/csvFile")),
        ],
    },
    Table {
        key: "requests",
        heading: "Requests from the audit team",
        columns: &[
            ("No.", Text("/number")),
            ("Request", Text("/title")),
            ("Status", Words("/state")),
            ("Answers sent", Text("/sentAnswers")),
        ],
    },
];

/// A stored code as words: `follow_up_requested` reads "Follow-up requested".
fn words(code: &str) -> String {
    let words = code
        .replace('_', " ")
        .replace("follow up", "follow-up")
        .replace("github", "GitHub");
    let mut letters = words.chars();
    letters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(letters).collect()
    })
}

fn day(day: NaiveDate) -> String {
    day.format("%-d %b %Y").to_string()
}

/// The day of a date or a timestamp, in UTC.
fn day_of(value: &str) -> String {
    value.get(..10).map_or_else(
        || value.to_owned(),
        |date| date.parse().map_or_else(|_| date.to_owned(), day),
    )
}

/// `text` on one line with its Markdown marks escaped, so a title is printed as it was typed and
/// never opens a link, a heading or a column.
fn plain(text: &str) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(text.len());
    for (index, letter) in text.chars().enumerate() {
        if index == CELL_MAX {
            out.push('…');
            break;
        }
        if letter.is_ascii_punctuation() {
            out.push('\\');
        }
        out.push(letter);
    }
    out
}

fn cell(record: &Value, column: Column) -> String {
    let (Text(at) | Words(at) | Day(at)) = column;
    let text = match record.pointer(at) {
        Some(Value::String(text)) => match column {
            Text(_) => text.clone(),
            Words(_) => words(text),
            Day(_) => day_of(text),
        },
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    };
    if text.is_empty() {
        "—".to_owned()
    } else {
        plain(&text)
    }
}

fn list<'a>(handoff: &'a Value, key: &str) -> &'a [Value] {
    handoff[key].as_array().map_or(&[], Vec::as_slice)
}

/// Writes a table under its heading; nothing for an empty one.
fn table(out: &mut String, heading: &str, header: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n## {heading} ({})\n", rows.len());
    let _ = writeln!(out, "| {} |", header.join(" | "));
    let _ = writeln!(out, "|{}", " --- |".repeat(header.len()));
    let more = rows.len().saturating_sub(ROWS_MAX);
    for row in rows.into_iter().take(ROWS_MAX) {
        let _ = writeln!(out, "| {} |", row.join(" | "));
    }
    if more > 0 {
        let _ = writeln!(out, "\n{more} more are in {HANDOFF_FILE}.");
    }
}

/// What the audit team last decided on each check revision, by check and digest.
fn dispositions(handoff: &Value) -> BTreeMap<(&str, &str), &str> {
    let mut latest = BTreeMap::new();
    // The feedback runs from the oldest event to the newest.
    for event in list(handoff, "feedback") {
        if let (Some(check), Some(digest), Some(disposition)) = (
            event["selection"]["checkId"].as_str(),
            event["selection"]["evidenceRevisionDigest"].as_str(),
            event["disposition"].as_str(),
        ) {
            latest.insert((check, digest), disposition);
        }
    }
    latest
}

fn checks(handoff: &Value) -> Vec<Vec<String>> {
    let decided = dispositions(handoff);
    list(handoff, "checks")
        .iter()
        .map(|check| {
            let id = check["checkId"].as_str().unwrap_or_default();
            let digest = check["evidenceRevisionDigest"].as_str().unwrap_or_default();
            let disposition = decided
                .get(&(id, digest))
                .map_or_else(|| "None recorded".to_owned(), |code| words(code));
            if check["evidence"].is_object() {
                vec![
                    cell(check, Text("/evidence/title")),
                    cell(check, Words("/evidence/status")),
                    cell(check, Day("/evidence/checkedAt")),
                    disposition,
                ]
            } else {
                let left_out = if check["withdrawn"] == true {
                    "Withdrawn"
                } else {
                    "Removed under retention"
                };
                vec![
                    plain(id),
                    left_out.to_owned(),
                    cell(check, Day("/withdrawnAt")),
                    disposition,
                ]
            }
        })
        .collect()
}

fn team(handoff: &Value) -> Vec<Vec<String>> {
    list(handoff, "auditTeam")
        .iter()
        .map(|reviewer| {
            let name = reviewer["displayName"]
                .as_str()
                .or_else(|| reviewer["memberId"].as_str())
                .unwrap_or_default();
            vec![
                plain(name),
                if reviewer["lead"] == true {
                    "Lead auditor"
                } else {
                    "Auditor"
                }
                .to_owned(),
                cell(reviewer, Day("/invitedAt")),
                cell(reviewer, Day("/removedAt")),
            ]
        })
        .collect()
}

/// The summary's text from the serialized `handoff.json`.
fn report(handoff: &Value, facts: &Facts<'_>) -> Report {
    let engagement = facts.engagement;
    let period = engagement.as_of_on.map_or_else(
        || {
            // The stored end is the first day after the period.
            let last = engagement
                .period_until
                .checked_sub_days(Days::new(1))
                .unwrap_or(engagement.period_until);
            (
                "Period",
                format!("{} to {}", day(engagement.period_from), day(last)),
            )
        },
        |as_of| ("As of", day(as_of)),
    );
    let mut content = String::new();
    if let Some(notice) = handoff["opinionNotice"].as_str() {
        let _ = writeln!(content, "{notice}");
    }
    let _ = writeln!(
        content,
        "\nThis summary lists what the package holds. The full records are in {HANDOFF_FILE}, and a file named here is in the package under that path."
    );
    if let Some(note) = facts.not_included {
        let _ = writeln!(content, "\n{}", plain(note));
    }
    table(
        &mut content,
        "Audit team",
        &["Name", "Role", "Invited", "Removed"],
        team(handoff),
    );
    table(
        &mut content,
        "Checks",
        &["Check", "Result", "Checked", "Audit team's disposition"],
        checks(handoff),
    );
    for shown in TABLES {
        let header: Vec<&str> = shown.columns.iter().map(|(name, _)| *name).collect();
        let rows = list(handoff, shown.key)
            .iter()
            .map(|record| {
                shown
                    .columns
                    .iter()
                    .map(|(_, column)| cell(record, *column))
                    .collect()
            })
            .collect();
        table(&mut content, shown.heading, &header, rows);
    }
    let feedback = list(handoff, "feedback")
        .iter()
        .map(|event| {
            let author = event["authorDisplayName"]
                .as_str()
                .or_else(|| event["authorMemberId"].as_str())
                .unwrap_or_default();
            let kind = event["disposition"]
                .as_str()
                .or_else(|| event["kind"].as_str())
                .unwrap_or_default();
            vec![
                cell(event, Day("/recordedAt")),
                plain(author),
                words(kind),
                cell(event, Text("/message")),
            ]
        })
        .collect();
    table(
        &mut content,
        "Dispositions and follow-ups",
        &["Date", "Person", "Kind", "Note"],
        feedback,
    );
    Report {
        title: engagement.title.clone(),
        facts: vec![
            period,
            ("State at export", words(&engagement.state_at_export)),
            (
                "Exported",
                format!(
                    "{}, {}",
                    pdf::isolated(facts.exported_by),
                    facts.exported_at.format("%-d %b %Y, %H:%M UTC")
                ),
            ),
        ],
        content,
        footer: format!(
            "{}, audit handoff summary",
            pdf::isolated(&engagement.title)
        ),
    }
}

/// The bytes of `summary.pdf`. A character the PDF cannot show never holds up the export:
/// `handoff.json` has the text as it was typed.
pub(super) async fn write(handoff: &[u8], facts: &Facts<'_>) -> Result<Vec<u8>, AppError> {
    let handoff: Value =
        serde_json::from_slice(handoff).map_err(|_| super::handoff::unavailable())?;
    pdf::report_bytes(report(&handoff, facts)).await
}
