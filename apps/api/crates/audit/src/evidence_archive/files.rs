//! Writes the archive's own files: what it is, its lists, the attached check results and the
//! policies. The stored files are streamed beside them.

use std::fmt::Write as _;

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use open_compliance_core::csv_export::{CRLF, write_row};
use sqlx::{Postgres, Transaction};

use super::{
    Subject,
    collect::{Collected, Kind, Place, check_path, policy_file},
    too_large, unavailable,
};
use crate::{
    AppError,
    access::Member,
    attachment::CSV_BOM,
    audit_engagement::{
        handoff::{MAX_DOWNLOAD_BYTES, render_policy_markdown},
        period::EvidenceWindow,
    },
    check_review_store,
    errors::database_unavailable,
    handoff_package::package::PackageArtifact,
};

/// Why a stored file's row carries no file.
const DELETED: &str = "Not included: deleted under the workspace's retention rules";
/// Why a file or policy the member may not open is named without its title.
const NOT_OPEN: &str = "Not included: the person who made this archive may not open it";
const NO_FILE: &str = "Recorded without a stored file";

pub(super) struct Facts<'a> {
    pub(super) subject: &'a Subject,
    pub(super) window: Option<EvidenceWindow>,
    pub(super) written_at: DateTime<Utc>,
    pub(super) written_by: &'a str,
}

/// The first and last day of a period, both included.
pub(super) fn days(window: EvidenceWindow) -> Option<(NaiveDate, NaiveDate)> {
    window.from.zip(window.until.pred_opt())
}

/// The generated files, kept in memory within the limit an audit package has for its own.
struct Files {
    files: Vec<PackageArtifact>,
    left: usize,
}

impl Files {
    fn push(&mut self, path: String, bytes: Vec<u8>) -> Result<(), AppError> {
        self.left = self.left.checked_sub(bytes.len()).ok_or_else(too_large)?;
        self.files.push(PackageArtifact { path, bytes });
        Ok(())
    }
}

pub(super) async fn generate(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    found: &Collected,
    facts: &Facts<'_>,
) -> Result<Vec<PackageArtifact>, AppError> {
    let mut files = Files {
        files: Vec::new(),
        left: MAX_DOWNLOAD_BYTES,
    };
    files.push("README.txt".to_owned(), readme(found, facts).into_bytes())?;
    files.push("controls.csv".to_owned(), controls(found)?)?;
    files.push("evidence.csv".to_owned(), evidence(found)?)?;
    files.push("tests.csv".to_owned(), tests(found)?)?;
    for policy in &found.policies {
        files.push(policy_file(policy), render_policy_markdown(policy))?;
    }
    for (check, digest) in found.checks() {
        let mut receipt = check_review_store::receipt(tx, member, check, digest)
            .await
            .map_err(|error| match error {
                check_review_store::Error::Storage(error) => database_unavailable(error),
                _ => {
                    tracing::error!("An attached check result could not be read");
                    unavailable()
                }
            })?;
        receipt.evidence.sort_all_objects();
        let bytes = serde_json::to_vec_pretty(&receipt).map_err(|_| unavailable())?;
        files.push(check_path(digest), bytes)?;
    }
    Ok(files.files)
}

fn readme(found: &Collected, facts: &Facts<'_>) -> String {
    let what = match facts.subject {
        Subject::Framework(_) => "Framework",
        Subject::Control { .. } => "Control",
    };
    let period = match facts.window.and_then(days) {
        Some((from, to)) => format!("{from} to {to}, both days included (UTC)"),
        None => "None: the evidence in use when the archive was made".to_owned(),
    };
    let tests = if facts.window.is_some() {
        "the latest result each target had inside the period, as it was recorded"
    } else {
        "the result each test had when the archive was made"
    };
    let mut out = format!(
        "Evidence archive

{what}: {}
Period: {period}
Made at: {}
Made by: {}

This archive collects evidence recorded in the workspace. It is not the result of an audit, it is
not signed, and it does not say whether a requirement is met. That judgement belongs to the auditor.

controls.csv   {} controls{}
evidence.csv   Each piece of evidence, the control it supports and its file here
tests.csv      {} automated test results: {tests}
documents/     {} stored files, each version once
checks/        {} check results attached to a control, with the facts they were read from
policies/      {} policy revisions in force
",
        one_line(facts.subject.title()),
        facts.written_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        one_line(facts.written_by),
        found.controls.len(),
        match facts.subject {
            Subject::Framework(_) =>
                " mapped to the framework's requirements. One without evidence is listed too",
            Subject::Control { .. } => "",
        },
        found.tests.len(),
        found.documents().len(),
        found.checks().len(),
        found.policies.len(),
    );
    let left_out = found.left_out();
    if left_out > 0 {
        let _ = write!(
            out,
            "\nNot included: {left_out}. evidence.csv says which and why.\n"
        );
    }
    out.replace('\n', CRLF)
}

/// A name a person typed, kept on its own line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A CSV file built in memory, which a write cannot fail on.
struct Csv(Vec<u8>);

impl Csv {
    fn new(header: &[&str]) -> Result<Self, AppError> {
        let mut csv = Self(CSV_BOM.as_bytes().to_vec());
        csv.row(header)?;
        Ok(csv)
    }

    fn row(&mut self, cells: &[&str]) -> Result<(), AppError> {
        write_row(&mut self.0, cells, CRLF).map_err(|_| unavailable())
    }
}

fn controls(found: &Collected) -> Result<Vec<u8>, AppError> {
    let mut csv = Csv::new(&[
        "Control ID",
        "Control",
        "Applicability",
        "Owner",
        "Requirements",
        "Evidence",
        "Policies",
        "Automated test results",
    ])?;
    for control in &found.controls {
        let evidence = found
            .evidence
            .iter()
            .filter(|evidence| evidence.control_id == control.id)
            .count();
        let policies = found
            .policy_links
            .iter()
            .filter(|(id, _)| *id == control.id)
            .count();
        let tests = found
            .tests
            .iter()
            .filter(|test| test.control_ids.contains(&control.id))
            .count();
        csv.row(&[
            &control.id.to_string(),
            &control.title,
            &control.applicability,
            &control.owner,
            &control.requirements,
            &evidence.to_string(),
            &policies.to_string(),
            &tests.to_string(),
        ])?;
    }
    Ok(csv.0)
}

const fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Document => "Document",
        Kind::RequestAnswer => "Answer to an evidence request",
        Kind::Record => "Evidence record",
        Kind::Check => "Check result",
        Kind::ScanResult => "Cloud scan result",
        Kind::RestoreDrill => "Restore drill",
    }
}

fn evidence(found: &Collected) -> Result<Vec<u8>, AppError> {
    let mut csv = Csv::new(&[
        "Control ID",
        "Control",
        "Kind",
        "Title",
        "Evidence date",
        "Covers from",
        "Covers to",
        "Valid until",
        "Result",
        "Reference",
        "File",
        "Note",
    ])?;
    let day = |date: Option<NaiveDate>| date.map(|date| date.to_string()).unwrap_or_default();
    for control in &found.controls {
        let id = control.id.to_string();
        for evidence in found
            .evidence
            .iter()
            .filter(|evidence| evidence.control_id == control.id)
        {
            let (file, note) = match evidence.place() {
                Place::File(path) => (path, ""),
                Place::RowOnly => (String::new(), NO_FILE),
                Place::Deleted => (String::new(), DELETED),
                Place::NotOpenToMember => (String::new(), NOT_OPEN),
            };
            csv.row(&[
                &id,
                &control.title,
                kind_label(evidence.kind),
                evidence.title.as_deref().unwrap_or_default(),
                &evidence.dated.to_string(),
                &day(evidence.covers_from),
                &day(evidence.covers_to),
                &day(evidence.valid_until),
                evidence.result.as_deref().unwrap_or_default(),
                evidence.reference.as_deref().unwrap_or_default(),
                &file,
                note,
            ])?;
        }
        for policy in found.policies_of(control.id) {
            csv.row(&[
                &id,
                &control.title,
                "Policy",
                &policy.title,
                &policy.effective_from.to_string(),
                "",
                "",
                "",
                "",
                &format!("Revision {}", policy.revision),
                &policy_file(policy),
                "",
            ])?;
        }
        if !found.opens_policies {
            for _ in found
                .policy_links
                .iter()
                .filter(|(linked, _)| *linked == control.id)
            {
                csv.row(&[
                    &id,
                    &control.title,
                    "Policy",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    NOT_OPEN,
                ])?;
            }
        }
    }
    Ok(csv.0)
}

fn tests(found: &Collected) -> Result<Vec<u8>, AppError> {
    let mut csv = Csv::new(&[
        "Control IDs",
        "Test",
        "Test ID",
        "Source",
        "Target",
        "Result",
        "Checked at",
    ])?;
    for test in &found.tests {
        let controls: Vec<String> = test.control_ids.iter().map(i64::to_string).collect();
        csv.row(&[
            &controls.join("; "),
            &test.title,
            &test.rule_id,
            &test.provider,
            test.target.as_deref().unwrap_or_default(),
            &test.result,
            &test.checked_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        ])?;
    }
    Ok(csv.0)
}
