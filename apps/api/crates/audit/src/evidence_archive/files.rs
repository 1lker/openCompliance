//! Writes the archive's own files: what it is, its lists, the attached check results and the
//! policies. The stored files are streamed beside them.

use std::{collections::BTreeSet, fmt::Write as _};

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use open_compliance_core::csv_export::{CRLF, CsvSeparator, write_row};
use sqlx::{Postgres, Transaction};

use super::{
    Subject,
    collect::{
        Collected, Control, DeletedResults, Evidence, Kind, Lapse, Place, TestResult, check_path,
        exceptions_when, policy_file,
    },
    too_large, unavailable,
};
use crate::{
    AppError,
    access::Member,
    attachment::CSV_BOM,
    audit_engagement::{
        handoff::{MAX_DOWNLOAD_BYTES, MAX_PICTURE_BYTES, MAX_RECEIPT_TEXT_BYTES},
        period::EvidenceWindow,
    },
    check_review_store,
    control_register::iso27001_soa::store::read_approved_export,
    errors::database_unavailable,
    handoff_package::package::PackageArtifact,
};

/// Why a stored file's row carries no file.
const DELETED: &str = "Not included: deleted under the workspace's retention rules";
/// Why a file or policy the member may not open is named without its title.
const NOT_OPEN: &str = "Not included: the person who made this archive may not open it";
/// Attached check results read from the database at once.
const RECEIPTS_PER_READ: usize = 500;
/// The result of a row that stands for results that are gone.
const DELETED_RESULT: &str = "deleted";
const NO_FILE: &str = "Recorded without a stored file";
/// Why a linked policy, or the linked statement, has no text here.
const NOT_IN_FORCE: &str = "Not included: no approved version in force";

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
    if matches!(facts.subject, Subject::Framework(_)) {
        files.push("not-applicable.csv".to_owned(), not_applicable(found)?)?;
    }
    files.push("evidence.csv".to_owned(), evidence(found, facts)?)?;
    files.push("tests.csv".to_owned(), tests(found, facts)?)?;
    for document in &found.policy_documents {
        files.push(document.path.clone(), document.bytes.clone())?;
    }
    if let Some(statement) = &found.statement {
        let approved = read_approved_export(tx, &member.workspace_id, statement.id).await?;
        let bytes = serde_json::to_vec_pretty(&approved).map_err(|_| unavailable())?;
        files.push(statement.path(), bytes)?;
    }
    let checks: Vec<(&str, &str)> = found.checks().into_iter().collect();
    // Measured before any is loaded: results too large for one archive must not fill the memory first.
    let text_bytes = check_review_store::receipt_text_bytes(tx, member, &checks)
        .await
        .map_err(database_unavailable)?;
    if text_bytes > MAX_RECEIPT_TEXT_BYTES {
        return Err(too_large());
    }
    // In groups: the sign-in policy row is held until the transaction ends.
    for group in checks.chunks(RECEIPTS_PER_READ) {
        let receipts = check_review_store::receipts(tx, member, group)
            .await
            .map_err(|error| match error {
                check_review_store::Error::Storage(error) => database_unavailable(error),
                _ => {
                    tracing::error!("An attached check result could not be read");
                    unavailable()
                }
            })?;
        for mut receipt in receipts {
            receipt.evidence.sort_all_objects();
            let bytes = serde_json::to_vec_pretty(&receipt).map_err(|_| unavailable())?;
            files.push(check_path(&receipt.evidence_revision_digest), bytes)?;
        }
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
        "the latest result each target had inside the period, as it was
               recorded. A failure from before the period, a target that did not run in it and one
               whose latest run had nothing to test are not listed. The note says when a result did
               not count any more at the end of the period, or now while the period runs, and when a
               later one has been deleted"
    } else {
        "the result each test had when the archive was made, over all its
               targets"
    };
    let meaning = if facts.window.is_some() {
        "The period keeps evidence that is about one of its days: evidence dated inside it, evidence
dated earlier that covers or is valid on one of its days, and policies in force on one of
them. Evidence dated earlier without such days is left out. The controls, and what is attached to
them, are those of the day the archive was made."
    } else {
        "Without a period the archive holds everything attached to the controls when it was made, also
evidence that has expired; its note says so."
    };
    let not_applicable = match facts.subject {
        Subject::Framework(_) => format!(
            "not-applicable.csv
               {} requirements of the framework that do not apply, with who decided it, when and why
",
            found.not_applicable.len()
        ),
        Subject::Control { .. } => String::new(),
    };
    let level = found.level.as_ref().map_or_else(String::new, |level| {
        format!(
            "Level: {}, chosen by {} on {}\n",
            one_line(&level.name),
            one_line(level.chosen_by.name_or_not_set()),
            level.chosen_at.date_naive()
        )
    });
    let mut out = format!(
        "Evidence archive

{what}: {}
{level}Period: {period}
Made at: {}
Made by: {}

This archive collects evidence recorded in the workspace. It is not the result of an audit, it is
not signed, and it does not say whether a requirement is met. That judgement belongs to the auditor.
Evidence and results can name people. Share the archive only with those who may see that.

{meaning}

controls.csv   {} controls{}
{not_applicable}evidence.csv   Each piece of evidence, the control it supports, its file here and its digest.
               A stored file's digest is the SHA-256 of its bytes; that of any other row is the one
               the workspace recorded.
               A check attached to a control reads as the latest run on the same target that
               counts{by_then}: a passed one can read failed, and insufficient
               evidence when the target of that failure is no longer read. A failed one reads passed only once
               it is proven fixed, and insufficient evidence when that proof no longer counts or a
               later run could not read enough. Either reads not_applicable once all that failed is
               left out of the tests, and insufficient evidence when that run no longer counts. The
               note says which run took its place.
               Coverage says how much the source read: a result with partial or incomplete coverage
               says nothing about the rest. The note also says when evidence was attached to an
               earlier revision of the control
tests.csv      {} automated test results: {tests}.
               Resources left out were not tested because a member decided so
documents/     {} stored files, each version once
checks/        {} check results attached to a control, with the facts they were read from
policies/      {} policy revisions in force, each with the pictures its text shows and the
               approved exceptions to it that were in force
statements/    {} approved Statement of Applicability
",
        one_line(facts.subject.title()),
        facts.written_at.to_rfc3339_opts(SecondsFormat::Secs, true),
        one_line(facts.written_by),
        found.controls.len(),
        match facts.subject {
            Subject::Framework(_) if found.level.is_some() =>
                " mapped to the framework's requirements. One without evidence is listed too,
               and so is one mapped only to requirements outside the level",
            Subject::Framework(_) =>
                " mapped to the framework's requirements. One without evidence is listed too",
            Subject::Control { .. } => "",
        },
        found.tests.len(),
        found.documents().len(),
        found.checks().len(),
        found.policies.len(),
        usize::from(found.statement.is_some()),
        by_then = if facts.window.is_some() {
            " by the end of the period"
        } else {
            ""
        },
    );
    let left_out = found.left_out();
    if left_out > 0 {
        let _ = write!(
            out,
            "\nNot included: {left_out}. evidence.csv and tests.csv say which and why.\n"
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
        write_row(&mut self.0, cells, CsvSeparator::Comma, CRLF).map_err(|_| unavailable())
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
            .count()
            + usize::from(found.statement.is_some() && found.statement_links.contains(&control.id));
        let policies = found
            .policies_of(control.id)
            .map(|policy| &policy.policy_id)
            .collect::<BTreeSet<_>>()
            .len();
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

fn not_applicable(found: &Collected) -> Result<Vec<u8>, AppError> {
    let mut csv = Csv::new(&[
        "Requirement",
        "Title",
        "Reason",
        "Decided by",
        "Decided on",
        "Decided in",
    ])?;
    for requirement in &found.not_applicable {
        csv.row(&[
            &requirement.identifier,
            &requirement.title,
            requirement.reason.as_deref().unwrap_or_default(),
            requirement.decided_by.name_or_not_set(),
            &requirement.decided_at.date_naive().to_string(),
            if requirement.in_statement {
                "Statement of Applicability"
            } else {
                "Framework"
            },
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

/// The last day an archive speaks for: that of the period, or the day it is made while that is ahead.
fn last_day(facts: &Facts<'_>) -> NaiveDate {
    let today = facts.written_at.date_naive();
    facts
        .window
        .and_then(days)
        .map_or(today, |(_, last)| last.min(today))
}

/// What a reader of the row must know beside its result: how it was replaced, who reported it,
/// whether the control changed or it has expired since, and why it has no file.
fn notes(evidence: &Evidence, control: &Control, last_day: NaiveDate) -> String {
    let mut notes = Vec::new();
    if let Some(at) = evidence.replaced_at {
        let attached = match evidence.attached_result.as_deref() {
            Some("failed") => "Failed",
            Some("insufficient_evidence") => "Insufficient evidence",
            _ => "Passed",
        };
        notes.push(format!(
            "{attached} on {}; a later run on the same target took its place on {}. The file holds the earlier result",
            evidence.dated,
            at.date_naive()
        ));
        match evidence.lapsed_run.as_deref() {
            Some("passed") => notes.push(
                "The later run passed, but it no longer counts: it is too old, its source is \
                 disconnected, or its target or test does not count in the workspace any more"
                    .to_owned(),
            ),
            Some("failed") => notes.push(
                "The later run failed. Its target is no longer read, so nothing shows whether that was \
                 fixed"
                    .to_owned(),
            ),
            Some(_) => notes.push(
                "In the later run all that failed was left out of the tests, but it no longer counts: \
                 its source is disconnected, or its target or test does not count in the workspace any more"
                    .to_owned(),
            ),
            None => {}
        }
    }
    if evidence.failure_deleted {
        notes.push(
            "A later failure of the same test was deleted under the workspace's retention rules. Its \
             target is not known any more, so it may have replaced this pass"
                .to_owned(),
        );
    }
    if let Some(token) = &evidence.reported_by {
        notes.push(format!(
            "Self-reported by a script through the API token {token}"
        ));
    }
    if evidence.imported {
        notes.push("Imported by a person from a scan file, not read by a connector".to_owned());
    }
    if let Some(revision) = evidence
        .control_revision
        .filter(|revision| *revision < control.revision)
    {
        notes.push(format!(
            "Attached to revision {revision} of the control; the current one is {}",
            control.revision
        ));
    }
    if let Some(until) = evidence.valid_until.filter(|until| *until < last_day) {
        notes.push(format!("Expired: valid until {until}"));
    }
    match evidence.place() {
        Place::File(_) => {}
        Place::RowOnly => notes.push(NO_FILE.to_owned()),
        Place::Deleted => notes.push(DELETED.to_owned()),
        Place::NotOpenToMember => notes.push(NOT_OPEN.to_owned()),
    }
    notes.join(". ")
}

/// Which pictures of a policy did not fit, as its text names them.
fn pictures_note(pictures: &[String]) -> String {
    format!(
        "Not included: {} of its pictures, because one archive holds at most {} MiB of policy pictures: {}",
        pictures.len(),
        MAX_PICTURE_BYTES / (1024 * 1024),
        pictures.join("; ")
    )
}

/// One line of `evidence.csv`; the cells that do not apply stay empty.
#[derive(Default)]
struct Row<'a> {
    kind: &'a str,
    title: &'a str,
    dated: String,
    covers_from: String,
    covers_to: String,
    valid_until: String,
    result: &'a str,
    coverage: &'a str,
    reference: String,
    file: String,
    digest: &'a str,
    note: &'a str,
}

fn evidence(found: &Collected, facts: &Facts<'_>) -> Result<Vec<u8>, AppError> {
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
        "Coverage",
        "Reference",
        "File",
        "Digest",
        "Note",
    ])?;
    let day = |date: Option<NaiveDate>| date.map(|date| date.to_string()).unwrap_or_default();
    let last_day = last_day(facts);
    for control in &found.controls {
        let id = control.id.to_string();
        let mut write = |row: &Row<'_>| {
            csv.row(&[
                &id,
                &control.title,
                row.kind,
                row.title,
                &row.dated,
                &row.covers_from,
                &row.covers_to,
                &row.valid_until,
                row.result,
                row.coverage,
                &row.reference,
                &row.file,
                row.digest,
                row.note,
            ])
        };
        for evidence in found
            .evidence
            .iter()
            .filter(|evidence| evidence.control_id == control.id)
        {
            let digest = evidence.digest.as_deref().unwrap_or_default();
            let (file, digest) = match evidence.place() {
                Place::File(path) => (path, digest),
                Place::RowOnly | Place::Deleted => (String::new(), digest),
                Place::NotOpenToMember => (String::new(), ""),
            };
            write(&Row {
                kind: kind_label(evidence.kind),
                title: evidence.title.as_deref().unwrap_or_default(),
                dated: evidence.dated.to_string(),
                covers_from: day(evidence.covers_from),
                covers_to: day(evidence.covers_to),
                valid_until: day(evidence.valid_until),
                result: evidence.result.as_deref().unwrap_or_default(),
                coverage: evidence.coverage.as_deref().unwrap_or_default(),
                reference: evidence.reference.clone().unwrap_or_default(),
                file,
                digest,
                note: &notes(evidence, control, last_day),
            })?;
        }
        for policy in found.policies_of(control.id) {
            let file = policy_file(policy);
            let exceptions = (policy.exception_count > 0).then(|| {
                format!(
                    "Exceptions to it in force {}: {}. The file names them",
                    exceptions_when(facts.window),
                    policy.exception_count
                )
            });
            let pictures = found
                .pictures_left_out
                .get(&file)
                .map(|pictures| pictures_note(pictures));
            let note: Vec<String> = exceptions.into_iter().chain(pictures).collect();
            let note = note.join(". ");
            write(&Row {
                kind: "Policy",
                title: &policy.title,
                dated: policy.effective_from.to_string(),
                reference: format!("Revision {}", policy.revision),
                file,
                digest: &policy.revision_digest,
                note: &note,
                ..Row::default()
            })?;
        }
        for link in found
            .policy_links
            .iter()
            .filter(|link| link.control_id == control.id && !found.holds_policy(link.policy_id))
        {
            let (title, note) = if found.opens_policies {
                (link.title.as_str(), NOT_IN_FORCE)
            } else {
                ("", NOT_OPEN)
            };
            write(&Row {
                kind: "Policy",
                title,
                note,
                ..Row::default()
            })?;
        }
        if found.statement_links.contains(&control.id) {
            const KIND: &str = "Statement of Applicability";
            write(&match &found.statement {
                Some(statement) => Row {
                    kind: KIND,
                    title: &statement.title,
                    dated: statement.approved_on.to_string(),
                    reference: format!("Version {}", statement.version),
                    file: statement.path(),
                    ..Row::default()
                },
                None => Row {
                    kind: KIND,
                    note: if found.opens_statements {
                        NOT_IN_FORCE
                    } else {
                        NOT_OPEN
                    },
                    ..Row::default()
                },
            })?;
        }
    }
    Ok(csv.0)
}

/// The moment a period's results are judged at: its end, or the making of the archive while it runs.
fn judged_at(facts: &Facts<'_>) -> String {
    let today = facts.written_at.date_naive();
    match facts.window.and_then(days) {
        Some((_, last)) if last < today => format!("at the end of {last}"),
        _ => "when the archive was made".to_owned(),
    }
}

/// Why a result in a period did not count any more at its end, and whether a later one is missing.
fn test_note(test: &TestResult, judged_at: &str) -> String {
    let mut notes = Vec::new();
    if test.later_deleted {
        notes.push(
            "May not be the latest result: a later one of this test in the period was deleted under the \
             workspace's retention rules, and its target is not known any more"
                .to_owned(),
        );
    }
    if let Some(lapse) = test.lapse {
        let reason = match lapse {
            Lapse::TooOld => "no later run had confirmed the pass in time",
            Lapse::SourceStopped => {
                "its source had been disconnected, turned off or set up again since"
            }
            Lapse::TargetLeft => {
                "what it was read from was no longer in scope, or not read again since"
            }
            Lapse::PullRequestsUnread => "not every pull request had been read",
            Lapse::OthersUnread => {
                "the test had not read another account, repository, subscription or project it was to read"
            }
        };
        notes.push(format!("Did not count {judged_at}: {reason}"));
    }
    notes.join(". ")
}

/// What a row for deleted results stands for.
fn deleted_note(deleted: &DeletedResults) -> String {
    let whose = if deleted.latest.rule_id.is_some() {
        "of this test"
    } else {
        "of tests that are not known any more, which may be of these controls or of others,"
    };
    format!(
        "Not included: {} latest results of the period {whose} deleted under the workspace's retention \
         rules. A target whose result was deleted may be missing above. Checked at is the last of them",
        deleted.amount
    )
}

fn tests(found: &Collected, facts: &Facts<'_>) -> Result<Vec<u8>, AppError> {
    let mut csv = Csv::new(&[
        "Control IDs",
        "Test",
        "Test ID",
        "Source",
        "Target",
        "Result",
        "Checked at",
        "Coverage",
        "Resources left out",
        "Note",
    ])?;
    let judged_at = judged_at(facts);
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
            test.coverage.as_deref().unwrap_or_default(),
            &test.left_out.to_string(),
            &test_note(test, &judged_at),
        ])?;
    }
    for deleted in &found.deleted_tests {
        let controls: Vec<String> = deleted.control_ids.iter().map(i64::to_string).collect();
        csv.row(&[
            &controls.join("; "),
            &deleted.latest.title,
            deleted.latest.rule_id.as_deref().unwrap_or_default(),
            deleted.latest.provider.as_deref().unwrap_or_default(),
            "",
            DELETED_RESULT,
            &deleted
                .latest
                .checked_at
                .to_rfc3339_opts(SecondsFormat::Secs, true),
            "",
            "",
            &deleted_note(deleted),
        ])?;
    }
    Ok(csv.0)
}
