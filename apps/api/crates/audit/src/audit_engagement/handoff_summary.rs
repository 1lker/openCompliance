//! `summary.pdf` of a handoff package: what the package holds, for a person who opens it. It is
//! written from `handoff.json` alone, after every redaction and withdrawal, so it can name nothing
//! that file does not.

use std::{collections::BTreeMap, fmt::Write as _};

use chrono::{DateTime, Days, NaiveDate, TimeDelta, Utc};
use serde_json::Value;

use crate::{
    AppError,
    control_register::policies::pdf::{self, Report},
    handoff_package::{format::HANDOFF_FILE, manifest::EngagementHeader},
    people::NAME_NOT_SET,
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
    /// How much of its scope a scan covered, and whether its result was stale when it was imported.
    ScanCoverage,
    /// Whether a population holds every item, and up to which day.
    Completeness,
}

use Column::{Completeness, Day, ScanCoverage, Text, Words};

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
            ("Scan coverage", ScanCoverage),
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
            ("Treatment", Words("/treatment/strategy")),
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
        key: "requirementsNotApplicable",
        heading: "Requirements that do not apply",
        columns: &[
            ("Framework", Text("/framework")),
            ("Requirement", Text("/identifier")),
            ("Title", Text("/title")),
            ("Reason", Text("/reason")),
            ("Decided by", Text("/decidedBy/displayName")),
            ("Decided on", Day("/decidedAt")),
        ],
    },
    Table {
        key: "featuresNotInMenu",
        heading: "Features not in the team's menu",
        columns: &[("Feature", Text("/name"))],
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
            ("Completeness", Completeness),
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

/// A scan's coverage in the words of the engagement screen. A coverage that is not on record reads
/// "Unknown", never as a complete scan.
fn scan_coverage(record: &Value) -> String {
    let evidence = &record["evidence"];
    let coverage = match evidence["reportedCoverage"].as_str() {
        Some("complete") => "Complete",
        Some("partial") => "Partial",
        _ => "Unknown",
    };
    if evidence["freshnessAtImport"] == "stale" {
        format!("{coverage}, stale when imported")
    } else {
        coverage.to_owned()
    }
}

/// Whether a population is complete, and the last day it covers: the period may go on after it.
fn completeness(record: &Value) -> String {
    let state = match record["completeness"].as_str() {
        Some("complete") => "Complete".to_owned(),
        Some("incomplete") => match list(record, "gaps").len() {
            0 => "Incomplete".to_owned(),
            1 => "Incomplete, 1 gap".to_owned(),
            gaps => format!("Incomplete, {gaps} gaps"),
        },
        Some("unverified") => "Kept by hand, cannot be shown complete".to_owned(),
        _ => "Unknown".to_owned(),
    };
    // The stored end is the first moment after what the population covers.
    record["periodUntil"]
        .as_str()
        .and_then(|until| until.parse::<DateTime<Utc>>().ok())
        .map_or(state.clone(), |until| {
            let last = until - TimeDelta::microseconds(1);
            format!("{state}, until {}", day(last.date_naive()))
        })
}

fn cell(record: &Value, column: Column) -> String {
    let stored = |at: &str, shown: fn(&str) -> String| match record.pointer(at) {
        Some(Value::String(text)) => shown(text),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    };
    let text = match column {
        Text(at) => stored(at, str::to_owned),
        Words(at) => stored(at, words),
        Day(at) => stored(at, day_of),
        ScanCoverage => scan_coverage(record),
        Completeness => completeness(record),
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

/// A check's result, with the exception the organization approved for it: the failure stays a failure,
/// and the reader learns that it was accepted and until when.
fn result(check: &Value) -> String {
    let result = cell(check, Words("/evidence/status"));
    let accepted = ["exception", "coveredBy"].into_iter().find_map(|key| {
        let exception = &check[key];
        match exception["state"].as_str()? {
            "approved" => Some((exception, "approved until")),
            "expired" => Some((exception, "expired on")),
            _ => None,
        }
    });
    let Some((exception, until)) = accepted else {
        return result;
    };
    let scope = if exception["acceptedResources"].is_array() {
        " for some resources"
    } else {
        ""
    };
    let day = cell(exception, Day("/expiresAt"));
    format!("{result}, exception{scope} {until} {day}")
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
                    result(check),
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

/// A person by display name. The ID follows a name that is not set, so two such people stay apart.
pub(super) fn person(display_name: Option<&str>, member_id: &str) -> String {
    match display_name.map(str::trim) {
        Some(name) if !name.is_empty() => name.to_owned(),
        _ => format!("{NAME_NOT_SET} ({member_id})"),
    }
}

fn team(handoff: &Value) -> Vec<Vec<String>> {
    list(handoff, "auditTeam")
        .iter()
        .map(|reviewer| {
            let name = person(
                reviewer["displayName"].as_str(),
                reviewer["memberId"].as_str().unwrap_or_default(),
            );
            vec![
                plain(&name),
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

/// A finding report by its finding's title. A withdrawn one is named by its ID, because its title
/// is not in the package.
fn report_name(report: &Value) -> String {
    report["findingTitle"].as_str().map_or_else(
        || {
            let id = report["findingId"].as_str().unwrap_or_default();
            plain(&format!("Withdrawn report ({id})"))
        },
        plain,
    )
}

/// The finding reports, also those withdrawn since they were selected.
fn reports(handoff: &Value) -> Vec<Vec<String>> {
    list(handoff, "reports")
        .iter()
        .map(|report| {
            let withdrawn = report["withdrawn"] == true;
            let (outcome, on) = if withdrawn {
                ("Withdrawn".to_owned(), "/withdrawnAt")
            } else {
                (cell(report, Words("/outcome")), "/assessedOn")
            };
            vec![
                report_name(report),
                outcome,
                cell(report, Day(on)),
                cell(report, Text("/summary")),
            ]
        })
        .collect()
}

/// The records `handoff.json` holds at most one of, a row for each that is present.
fn single_records(handoff: &Value) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let statement = &handoff["applicabilityStatement"]["statement"];
    if statement.is_object() {
        rows.push(vec![
            cell(statement, Text("/title")),
            "Statement of Applicability".to_owned(),
            format!("{} entries", cell(statement, Text("/entryCount"))),
            cell(statement, Day("/createdAt")),
        ]);
    }
    let soa = &handoff["iso27001Soa"]["version"];
    if soa.is_object() {
        rows.push(vec![
            cell(soa, Text("/title")),
            "ISO 27001 Statement of Applicability".to_owned(),
            format!(
                "Version {}: {} applicable, {} excluded",
                cell(soa, Text("/versionNumber")),
                cell(soa, Text("/applicableCount")),
                cell(soa, Text("/excludedCount")),
            ),
            cell(soa, Day("/approvedAt")),
        ]);
    }
    let level = &handoff["frameworkLevel"];
    if level.is_object() {
        rows.push(vec![
            cell(level, Text("/framework")),
            "Framework level".to_owned(),
            format!(
                "{}: {} requirements outside it",
                cell(level, Text("/name")),
                cell(level, Text("/outsideLevel")),
            ),
            cell(level, Day("/chosenAt")),
        ]);
    }
    let sample = &handoff["githubWindowSample"];
    if sample.is_object() {
        rows.push(vec![
            "GitHub change sample".to_owned(),
            "Sample".to_owned(),
            format!(
                "{} of {} changes collected from {} until {}",
                list(sample, "samples").len(),
                cell(sample, Text("/window/populationCount")),
                cell(sample, Day("/window/windowFrom")),
                cell(sample, Day("/window/windowUntil")),
            ),
            cell(sample, Day("/window/recordedAt")),
        ]);
    }
    let repositories = &handoff["githubRepositories"];
    if repositories.is_object() {
        rows.push(vec![
            "GitHub repositories".to_owned(),
            "Source coverage".to_owned(),
            format!(
                "{} of {} selected repositories complete, {} not covered",
                cell(repositories, Text("/rollUp/complete")),
                cell(repositories, Text("/rollUp/selected")),
                cell(repositories, Text("/rollUp/notCovered")),
            ),
            cell(repositories, Day("/lastVerifiedAt")),
        ]);
    }
    rows
}

/// Where a feedback event's record stands in `handoff.json`: the kind of its selection, the list,
/// the pairs of pointers that match a record to the selection, and the pointer to its name.
type RecordPlace = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
);
const RECORD_PLACES: &[RecordPlace] = &[
    (
        "check",
        "checks",
        &[
            ("/checkId", "/checkId"),
            ("/evidenceRevisionDigest", "/evidenceRevisionDigest"),
        ],
        "/evidence/title",
    ),
    (
        "report",
        "reports",
        &[("/findingId", "/findingId"), ("/id", "/reportId")],
        "/findingTitle",
    ),
    (
        "manual_evidence",
        "manualEvidence",
        &[("/evidence/id", "/manualEvidenceId")],
        "/evidence/title",
    ),
    (
        "prowler_evidence",
        "prowlerEvidence",
        &[("/evidence/id", "/prowlerEvidenceId")],
        "/evidence/checkId",
    ),
    (
        "document_version",
        "documentVersions",
        &[("/documentId", "/documentId"), ("/version", "/version")],
        "/documentTitle",
    ),
    (
        "control",
        "controls",
        &[("/controlId", "/controlId"), ("/revision", "/revision")],
        "/title",
    ),
    (
        "policy_version",
        "policies",
        &[("/policyId", "/policyId"), ("/revision", "/revision")],
        "/title",
    ),
    (
        "policy_roster",
        "policyRosters",
        &[("/id", "/policyRosterId")],
        "/policyTitle",
    ),
    (
        "risk",
        "risks",
        &[("/id", "/riskId"), ("/revision", "/revision")],
        "/title",
    ),
    (
        "risk_snapshot",
        "riskSnapshots",
        &[("/id", "/snapshotId")],
        "/title",
    ),
];

/// The kind and name of the record a feedback event is about; its ID where the package no longer
/// names it.
fn record_of(handoff: &Value, selection: &Value) -> String {
    let kind = selection["kind"].as_str().unwrap_or_default();
    let (label, id) = match kind {
        "check" => ("Check", "/checkId"),
        "report" => ("Finding report", "/findingId"),
        "manual_evidence" => ("Manual evidence", "/manualEvidenceId"),
        "prowler_evidence" => ("Prowler finding", "/prowlerEvidenceId"),
        "document_version" => ("Document", "/documentId"),
        "control" => ("Control", "/controlId"),
        "policy_version" => ("Policy", "/policyId"),
        "policy_roster" => ("Policy acknowledgements", "/policyRosterId"),
        "risk" => ("Risk", "/riskId"),
        "risk_snapshot" => ("Risk snapshot", "/snapshotId"),
        "applicability_statement" => ("Statement of Applicability", "/statementId"),
        "iso27001_soa" => ("ISO 27001 Statement of Applicability", "/soaVersionId"),
        _ => return words(kind),
    };
    let name = match kind {
        "applicability_statement" => handoff.pointer("/applicabilityStatement/statement/title"),
        "iso27001_soa" => handoff.pointer("/iso27001Soa/version/title"),
        _ => RECORD_PLACES.iter().find(|place| place.0 == kind).and_then(
            |(_, key, matches, name)| {
                list(handoff, key)
                    .iter()
                    .find(|record| {
                        matches.iter().all(|(at, selected)| {
                            record.pointer(at).is_some()
                                && record.pointer(at) == selection.pointer(selected)
                        })
                    })?
                    .pointer(name)
            },
        ),
    };
    name.and_then(Value::as_str).map_or_else(
        || format!("{label} {}", cell(selection, Text(id))),
        |name| format!("{label}: {}", plain(name)),
    )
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
    let excluded = &handoff["requirementsExcludedInStatement"];
    if excluded.is_u64() {
        let _ = writeln!(
            content,
            "\nRequirements excluded in the Statement of Applicability: {excluded}."
        );
    }
    table(
        &mut content,
        "Finding reports",
        &["Finding", "Outcome", "Date", "Summary"],
        reports(handoff),
    );
    table(
        &mut content,
        "Statements of Applicability and GitHub",
        &["Record", "Kind", "What it holds", "Date"],
        single_records(handoff),
    );
    let feedback = list(handoff, "feedback")
        .iter()
        .map(|event| {
            let author = person(
                event["authorDisplayName"].as_str(),
                event["authorMemberId"].as_str().unwrap_or_default(),
            );
            let kind = event["disposition"]
                .as_str()
                .or_else(|| event["kind"].as_str())
                .unwrap_or_default();
            vec![
                cell(event, Day("/recordedAt")),
                plain(&author),
                words(kind),
                record_of(handoff, &event["selection"]),
                cell(event, Text("/message")),
            ]
        })
        .collect();
    table(
        &mut content,
        "Dispositions and follow-ups",
        &["Date", "Person", "Kind", "Record", "Note"],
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
/// `handoff.json` has the text as it was typed. The writing holds `turn` until it ends.
pub(super) async fn write(
    handoff: &[u8],
    facts: &Facts<'_>,
    turn: impl Send + 'static,
) -> Result<Vec<u8>, AppError> {
    let handoff: Value =
        serde_json::from_slice(handoff).map_err(|_| super::handoff::unavailable())?;
    pdf::report_bytes(report(&handoff, facts), turn).await
}
