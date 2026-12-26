//! Reads what an archive holds: the controls, the evidence attached to them, the results of their
//! automated tests and the policies in force, each only as far as the member may open it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_connectors::past_targets::{PastTargets, TargetRun};
use sqlx::{FromRow, PgConnection};

use super::{Subject, too_large};
use crate::{
    AppError,
    access::Member,
    audit_engagement::{
        handoff::{MAX_PICTURE_BYTES, policy_files},
        period::EvidenceWindow,
        policies::{self, SelectedPolicy},
    },
    checks::{
        PASS_COUNTS_DAYS, failure_may_be_deleted, result_counts, result_counts_at, source_gone,
    },
    connector_contract::github::RULE as PULL_REQUESTS,
    control_register::{
        self, PACK_ACTIVE,
        document_pins::changed_control_revision,
        evidence_links::counted_link_join,
        evidence_schedule::{OnDay, control_test_rules, current_tests_cte, unread_github_window},
        manual_evidence::ACCEPTING_DECISIONS,
    },
    custom_rules::{cadence_in_force, reported_at},
    custom_tests::RULE_ID_PREFIX,
    errors::{database_unavailable, invalid},
    evidence_documents::readable_sql,
    framework_packs::{
        applicability::{self, NotApplicableRequirement},
        levels::{self, ChosenLevel},
    },
    handoff_package::package::{PackageArtifact, PackageDocument, document_path, policy_path},
    people::person_json,
    route_guard::{READ_ISMS_APPROVALS, READ_POLICIES},
};

/// Most pieces of evidence one archive lists; more ask for a shorter period or a single control.
const EVIDENCE_ROWS_MAX: usize = 10_000;
/// Most automated test results one archive lists.
const TEST_ROWS_MAX: usize = 50_000;

#[derive(FromRow)]
pub(super) struct Control {
    pub(super) id: i64,
    pub(super) revision: i32,
    pub(super) title: String,
    pub(super) applicability: String,
    pub(super) owner: String,
    /// The framework's requirements the control is mapped to; in a single control's archive those of
    /// every active framework, under the framework's name.
    pub(super) requirements: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(super) enum Kind {
    Document,
    RequestAnswer,
    Record,
    Check,
    ScanResult,
    RestoreDrill,
}

/// One piece of evidence on one control.
#[derive(FromRow)]
pub(super) struct Evidence {
    pub(super) kind: Kind,
    pub(super) control_id: i64,
    /// The control's revision it was attached to. A document's is given only when what the control
    /// says changed since, as the control's page marks it.
    pub(super) control_revision: Option<i32>,
    /// Absent for a file the member may not open.
    pub(super) title: Option<String>,
    pub(super) dated: NaiveDate,
    pub(super) covers_from: Option<NaiveDate>,
    pub(super) covers_to: Option<NaiveDate>,
    pub(super) valid_until: Option<NaiveDate>,
    /// The result it counts with: that of the later run on the same target that took its place, if any.
    pub(super) result: Option<String>,
    /// How much of its scope the source of the result says it read.
    pub(super) coverage: Option<String>,
    /// The result it had when it was attached, for a check.
    pub(super) attached_result: Option<String>,
    /// The status of the later run when its answer no longer counts: a pass that is too old, whose source
    /// is disconnected, or whose target or test does not count in the workspace, or a run that left out
    /// all that failed and no longer counts for one of the last two reasons, or a failure whose
    /// target is no longer read.
    pub(super) lapsed_run: Option<String>,
    /// When the later run that took the place of the attached result ended.
    pub(super) replaced_at: Option<DateTime<Utc>>,
    /// A failure deleted since may have replaced the pass: nothing can tell any more.
    pub(super) failure_deleted: bool,
    /// The API token of the script that reported the result, for one no connector read.
    pub(super) reported_by: Option<String>,
    /// A person imported the result from a scan file; no connector read it.
    pub(super) imported: bool,
    pub(super) reference: Option<String>,
    document_id: Option<i64>,
    document_version: Option<i32>,
    file_name: Option<String>,
    size_bytes: Option<i64>,
    /// The digest of the stored file or attached check result, or the one recorded with a reference.
    pub(super) digest: Option<String>,
    check_id: Option<String>,
    readable: bool,
    /// The bytes were deleted under the workspace's retention rules.
    deleted: bool,
}

/// Where the archive keeps a piece of evidence.
pub(super) enum Place {
    File(String),
    /// Recorded without a stored file, so its row is all there is.
    RowOnly,
    Deleted,
    NotOpenToMember,
}

impl Evidence {
    pub(super) fn place(&self) -> Place {
        if !self.readable {
            return Place::NotOpenToMember;
        }
        if self.deleted {
            return Place::Deleted;
        }
        match (self.document(), self.check()) {
            (Some((id, version)), _) => Place::File(document_path(
                &id.to_string(),
                version,
                &portable_name(self.file_name.as_deref().unwrap_or_default()),
            )),
            (None, Some((_, digest))) => Place::File(check_path(digest)),
            (None, None) => Place::RowOnly,
        }
    }

    fn document(&self) -> Option<(i64, i32)> {
        self.document_id.zip(self.document_version)
    }

    fn check(&self) -> Option<(&str, &str)> {
        self.check_id.as_deref().zip(self.digest.as_deref())
    }
}

/// The device names Windows refuses as a file name, whatever extension follows.
const WINDOWS_DEVICES: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
/// The device names Windows refuses with a digit from 1 to 9 behind them.
const WINDOWS_PORTS: [&str; 2] = ["COM", "LPT"];

/// A stored file's name as Windows can also unpack it: a device name gets a `_` before it, and so
/// does a final dot behind it. [`document_path`] replaces the other characters.
fn portable_name(name: &str) -> String {
    let name = name.trim_start_matches('.');
    let stem = name.split('.').next().unwrap_or_default().to_uppercase();
    let is_device = WINDOWS_DEVICES.contains(&stem.as_str())
        || WINDOWS_PORTS.iter().any(|port| {
            stem.strip_prefix(port)
                .is_some_and(|digit| matches!(digit.as_bytes(), [b'1'..=b'9']))
        });
    format!(
        "{}{name}{}",
        if is_device { "_" } else { "" },
        if name.ends_with('.') { "_" } else { "" }
    )
}

/// The archive path of an attached check result.
pub(super) fn check_path(digest: &str) -> String {
    format!("checks/{}.json", digest.trim_start_matches("sha256:"))
}

/// Why the latest result in a period did not count any more at its end.
#[derive(Clone, Copy, Debug, Eq, PartialEq, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(super) enum Lapse {
    /// The pass was older than a pass of the test counts.
    TooOld,
    SourceStopped,
    TargetLeft,
    PullRequestsUnread,
    /// An account, repository, subscription or project the test was to read was in no run of it.
    OthersUnread,
}

/// The latest result of an automated test: of the whole test without a period, of one target
/// inside a period.
#[derive(FromRow)]
pub(super) struct TestResult {
    pub(super) control_ids: Vec<i64>,
    pub(super) title: String,
    pub(super) rule_id: String,
    pub(super) provider: String,
    pub(super) target: Option<String>,
    pub(super) result: String,
    pub(super) checked_at: DateTime<Utc>,
    /// How much of its scope the run says it read; the least of the targets for a whole test.
    pub(super) coverage: Option<String>,
    /// Resources the runs did not test because a member left them out.
    pub(super) left_out: i64,
    pub(super) lapse: Option<Lapse>,
    #[sqlx(default)]
    target_id: String,
    /// When the target ran next after the period, looked up only where results have been deleted.
    #[sqlx(default)]
    next_at: Option<DateTime<Utc>>,
    /// A later result in the period, deleted since, may have replaced this one.
    #[sqlx(default)]
    pub(super) later_deleted: bool,
}

impl TargetRun for TestResult {
    fn target_id(&self) -> &str {
        &self.target_id
    }

    fn checked_at(&self) -> DateTime<Utc> {
        self.checked_at
    }
}

/// A result deleted under the retention rules since that was the latest of its target in the period.
/// Its record named the target and is gone.
#[derive(Clone, FromRow)]
pub(super) struct DeletedResult {
    /// Both absent for a result deleted before its test was kept.
    pub(super) provider: Option<String>,
    pub(super) rule_id: Option<String>,
    pub(super) title: String,
    pub(super) checked_at: DateTime<Utc>,
    /// Until when no later run on its target was known: when one replaced it, or when it was deleted.
    alone_until: DateTime<Utc>,
}

impl DeletedResult {
    /// Whether it can have replaced `result`: of the same test, later, and before the target's next
    /// run that is still there.
    fn may_replace(&self, result: &TestResult) -> bool {
        let is_known = self.rule_id.is_some();
        self.checked_at > result.checked_at
            && (!is_known
                || (self.is_of(&result.provider, &result.rule_id)
                    && result.next_at.is_none_or(|next| next >= self.alone_until)))
    }

    fn is_of(&self, provider: &str, rule: &str) -> bool {
        self.provider.as_deref() == Some(provider) && self.rule_id.as_deref() == Some(rule)
    }
}

/// The deleted results of one test that a period's list misses.
pub(super) struct DeletedResults {
    pub(super) control_ids: Vec<i64>,
    /// The one checked last.
    pub(super) latest: DeletedResult,
    pub(super) amount: usize,
}

/// The latest run of a test on a target by the end of the period, also from before it.
#[derive(FromRow)]
struct LastRead {
    provider: String,
    rule_id: String,
    target_id: String,
    checked_at: DateTime<Utc>,
}

impl TargetRun for LastRead {
    fn target_id(&self) -> &str {
        &self.target_id
    }

    fn checked_at(&self) -> DateTime<Utc> {
        self.checked_at
    }
}

/// A policy that supports a control now, whatever became of its text.
#[derive(FromRow)]
pub(super) struct PolicyLink {
    pub(super) control_id: i64,
    pub(super) policy_id: i64,
    /// The title of its newest revision, also of a draft.
    pub(super) title: String,
}

/// The approved Statement of Applicability behind an evidence item.
#[derive(FromRow)]
pub(super) struct Statement {
    #[sqlx(rename = "record_id")]
    pub(super) id: i64,
    pub(super) version: i32,
    pub(super) title: String,
    #[sqlx(rename = "evidence_on")]
    pub(super) approved_on: NaiveDate,
}

impl Statement {
    pub(super) fn path(&self) -> String {
        format!(
            "statements/statement-of-applicability-v{}.json",
            self.version
        )
    }
}

pub(super) struct Collected {
    pub(super) controls: Vec<Control>,
    /// The framework's requirements that do not apply; none in a single control's archive.
    pub(super) not_applicable: Vec<NotApplicableRequirement>,
    /// The level of the framework the workspace works towards.
    pub(super) level: Option<ChosenLevel>,
    pub(super) evidence: Vec<Evidence>,
    pub(super) tests: Vec<TestResult>,
    pub(super) deleted_tests: Vec<DeletedResults>,
    /// The linked policies' revisions in force, once each; empty when the member may not open them.
    pub(super) policies: Vec<SelectedPolicy>,
    /// The texts of those policies, and the pictures they show.
    pub(super) policy_documents: Vec<PackageArtifact>,
    pub(super) policy_pictures: Vec<PackageArtifact>,
    /// The pictures that did not fit, by the path of the text that names them.
    pub(super) pictures_left_out: BTreeMap<String, Vec<String>>,
    pub(super) policy_links: Vec<PolicyLink>,
    pub(super) opens_policies: bool,
    /// The controls with an evidence item the Statement of Applicability stands behind.
    pub(super) statement_links: BTreeSet<i64>,
    /// The approved statement; absent without one and when the member may not open it.
    pub(super) statement: Option<Statement>,
    pub(super) opens_statements: bool,
}

impl Collected {
    /// Stored files by document and version, once each however many controls they support.
    pub(super) fn documents(&self) -> BTreeMap<(i64, i32), PackageDocument> {
        self.evidence
            .iter()
            .filter_map(|evidence| {
                let key = evidence.document()?;
                let Place::File(path) = evidence.place() else {
                    return None;
                };
                Some((
                    key,
                    PackageDocument {
                        path,
                        digest: evidence.digest.clone()?,
                        size: u64::try_from(evidence.size_bytes?).ok()?,
                    },
                ))
            })
            .collect()
    }

    /// Attached check results as `(check, digest)`, once each.
    pub(super) fn checks(&self) -> BTreeSet<(&str, &str)> {
        self.evidence
            .iter()
            .filter(|evidence| matches!(evidence.place(), Place::File(_)))
            .filter_map(Evidence::check)
            .collect()
    }

    /// Evidence recorded without a stored file.
    pub(super) fn records(&self) -> usize {
        self.evidence
            .iter()
            .filter(|evidence| matches!(evidence.place(), Place::RowOnly))
            .count()
    }

    /// Files, policy texts and pictures, the statement and tests with deleted results named as left out.
    pub(super) fn left_out(&self) -> usize {
        let files = self
            .evidence
            .iter()
            .filter(|evidence| matches!(evidence.place(), Place::Deleted | Place::NotOpenToMember))
            .count();
        let policies: BTreeSet<i64> = self
            .policy_links
            .iter()
            .filter(|link| !self.holds_policy(link.policy_id))
            .map(|link| link.policy_id)
            .collect();
        let statement = !self.statement_links.is_empty() && self.statement.is_none();
        let pictures: usize = self.pictures_left_out.values().map(Vec::len).sum();
        files + policies.len() + pictures + usize::from(statement) + self.deleted_tests.len()
    }

    /// Whether the archive holds a revision of the policy.
    pub(super) fn holds_policy(&self, policy: i64) -> bool {
        let id = policy.to_string();
        self.policies.iter().any(|held| held.policy_id == id)
    }

    /// The policy revisions in the archive that support a control.
    pub(super) fn policies_of(&self, control: i64) -> impl Iterator<Item = &SelectedPolicy> {
        let linked: BTreeSet<String> = self
            .policy_links
            .iter()
            .filter(|link| link.control_id == control)
            .map(|link| link.policy_id.to_string())
            .collect();
        self.policies
            .iter()
            .filter(move |policy| linked.contains(&policy.policy_id))
    }
}

pub(super) fn policy_file(policy: &SelectedPolicy) -> String {
    policy_path(&policy.policy_id, policy.revision)
}

pub(super) async fn collect(
    connection: &mut PgConnection,
    member: &Member,
    subject: &Subject,
    window: Option<EvidenceWindow>,
) -> Result<Collected, AppError> {
    let controls = controls(connection, member, subject).await?;
    let ids: Vec<i64> = controls.iter().map(|control| control.id).collect();
    let evidence = evidence(connection, member, &ids, window).await?;
    let (not_applicable, level) = match subject {
        Subject::Framework(pack) => {
            // Those in force at the end of the period, as the framework's figure of that day counts them.
            let end = window
                .and_then(|window| window.until.and_hms_opt(0, 0, 0))
                .map(|end| end.and_utc());
            let workspace = &member.workspace_id;
            (
                applicability::listed(connection, workspace, &[pack.id], end).await?,
                levels::chosen(connection, workspace, &[pack.id], end)
                    .await?
                    .remove(&pack.id),
            )
        }
        Subject::Control { .. } => (Vec::new(), None),
    };
    let (tests, deleted_tests) = match window {
        None => (current_tests(connection, member, &ids).await?, Vec::new()),
        Some(window) => tests_within(connection, member, &ids, window).await?,
    };
    if tests.len() > TEST_ROWS_MAX {
        return Err(too_large());
    }
    let policy_links = policy_links(connection, member, &ids).await?;
    let opens_policies = READ_POLICIES.admits(member);
    let policies = if opens_policies {
        policies_in_force(connection, member, &policy_links, window).await?
    } else {
        Vec::new()
    };
    let mut policy_documents = Vec::with_capacity(policies.len());
    let mut policy_pictures = Vec::new();
    let mut pictures_left_out = BTreeMap::new();
    let mut picture_bytes = MAX_PICTURE_BYTES;
    for policy in &policies {
        let files = policy_files(
            connection,
            &member.workspace_id,
            policy,
            exceptions_when(window),
            &mut picture_bytes,
        )
        .await?;
        if !files.pictures_left_out.is_empty() {
            pictures_left_out.insert(files.document.path.clone(), files.pictures_left_out);
        }
        policy_documents.push(files.document);
        policy_pictures.extend(files.pictures);
    }
    let statement_links = statement_links(connection, member, &ids).await?;
    let opens_statements = READ_ISMS_APPROVALS.admits(member);
    let statement = if opens_statements && !statement_links.is_empty() {
        statement_in_force(connection, member, window).await?
    } else {
        None
    };
    Ok(Collected {
        controls,
        not_applicable,
        level,
        evidence,
        tests,
        deleted_tests,
        policies,
        policy_documents,
        policy_pictures,
        pictures_left_out,
        policy_links,
        opens_policies,
        statement_links,
        statement,
        opens_statements,
    })
}

async fn controls(
    connection: &mut PgConnection,
    member: &Member,
    subject: &Subject,
) -> Result<Vec<Control>, AppError> {
    let definitions = control_register::current_control_definitions_including_retired();
    let owner = person_json("$1", "current.definition->>'ownerMemberId'");
    let each_framework = format!(
        "COALESCE((
             SELECT string_agg(mapped.name || ': ' || mapped.identifiers, '; ' ORDER BY mapped.name, mapped.id)
             FROM (
                 SELECT pack.id, pack.name,
                        string_agg(requirement.identifier, ', ' ORDER BY requirement.position) AS identifiers
                 FROM framework_requirement_mappings mapping
                 JOIN framework_pack_requirements requirement
                   ON (requirement.workspace_id, requirement.id) = (mapping.workspace_id, mapping.requirement_id)
                 JOIN framework_packs pack
                   ON (pack.workspace_id, pack.id) = (requirement.workspace_id, requirement.pack_id)
                 WHERE (mapping.workspace_id, mapping.control_id) = ($1, current.id)
                   AND mapping.unmapped_at IS NULL AND {PACK_ACTIVE}
                 GROUP BY pack.id, pack.name
             ) mapped
         ), '')"
    );
    let (requirements, from, condition, id) = match subject {
        Subject::Framework(pack) => (
            "mapped.requirements",
            "JOIN (
                 SELECT mapping.control_id,
                        string_agg(requirement.identifier, '; ' ORDER BY requirement.position) AS requirements
                 FROM framework_requirement_mappings mapping
                 JOIN framework_pack_requirements requirement
                   ON (requirement.workspace_id, requirement.id) = (mapping.workspace_id, mapping.requirement_id)
                 WHERE mapping.workspace_id = $1 AND mapping.unmapped_at IS NULL AND requirement.pack_id = $2
                 GROUP BY mapping.control_id
             ) mapped ON mapped.control_id = current.id
             JOIN program_controls control ON (control.workspace_id, control.id) = ($1, current.id)",
            "control.retired_at IS NULL",
            pack.id,
        ),
        Subject::Control { id, .. } => (each_framework.as_str(), "", "current.id = $2", *id),
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT current.id, current.revision, current.definition->>'title' AS title,
                current.definition->>'applicability' AS applicability,
                COALESCE(NULLIF({owner}->>'displayName', ''), current.definition->>'ownerMemberId', '') AS owner,
                {requirements} AS requirements
         FROM ({definitions}) current {from}
         WHERE {condition}
         ORDER BY current.id"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// The end of the period as a moment, or NULL without one, which reads as now.
const PERIOD_END: &str = "($4::date::timestamp AT TIME ZONE 'UTC')";

/// Everything attached to the controls now. A period keeps the evidence that is about one of its
/// days: from the day it covers first, or its own date, to the last day it covers or is valid. A
/// check result counts as its control's page counts it, at the end of the period.
async fn evidence(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
    window: Option<EvidenceWindow>,
) -> Result<Vec<Evidence>, AppError> {
    let pin_readable = readable_sql(member, "pin.workspace_id", "pin.document_id");
    let answer_readable = readable_sql(member, "answer.workspace_id", "answer.document_id");
    let accepted = format!(
        "EXISTS (SELECT 1 FROM control_evidence_request_reviews review
                 WHERE (review.workspace_id, review.control_id, review.evidence_request_id, review.attempt)
                     = (answer.workspace_id, answer.control_id, answer.evidence_request_id, answer.attempt)
                   AND review.decision IN ({ACCEPTING_DECISIONS}))"
    );
    let counted = counted_link_join("link", Some(PERIOD_END));
    let failure_deleted =
        failure_may_be_deleted("$1", "link.check_id", "link.checked_at", PERIOD_END);
    let pin_changed = changed_control_revision("pin");
    let query = format!(
        "SELECT found.* FROM (
             SELECT 'document' AS kind, pin.control_id, CASE WHEN {pin_readable} THEN document.title END AS title,
                    pin.evidence_on AS dated, NULL::date AS covers_from, NULL::date AS covers_to,
                    NULL::date AS valid_until, NULL::text AS result, NULL::text AS coverage,
                    NULL::timestamptz AS replaced_at, NULL::text AS reported_by, NULL::text AS reference,
                    pin.document_id, pin.document_version, stored.file_name, stored.size_bytes,
                    stored.content_digest AS digest, NULL::text AS check_id, {pin_readable} AS readable,
                    stored.tombstoned_at IS NOT NULL AS deleted, pin.id AS position,
                    CASE WHEN {pin_changed} IS NOT NULL
                         THEN COALESCE(pin.confirmed_control_revision, pin.control_revision) END AS control_revision,
                    false AS imported, false AS failure_deleted, NULL::text AS attached_result,
                    NULL::text AS lapsed_run
             FROM control_document_pins pin
             JOIN evidence_documents document
               ON (document.workspace_id, document.id) = (pin.workspace_id, pin.document_id)
             JOIN evidence_document_versions stored
               ON (stored.workspace_id, stored.document_id, stored.version)
                = (pin.workspace_id, pin.document_id, pin.document_version)
             WHERE pin.workspace_id = $1 AND pin.control_id = ANY($2) AND pin.removed_at IS NULL
             UNION ALL
             SELECT 'request_answer', answer.control_id, CASE WHEN {answer_readable} THEN answer.title END,
                    answer.evidence_on, answer.covers_from, answer.covers_to, answer.valid_until, NULL, NULL, NULL, NULL,
                    CASE WHEN {answer_readable} THEN answer.document_reference END,
                    answer.document_id, answer.document_version, stored.file_name, stored.size_bytes,
                    stored.content_digest, NULL, {answer_readable}, stored.tombstoned_at IS NOT NULL,
                    answer.evidence_request_id, answer.control_revision, false, false, NULL, NULL
             FROM control_evidence_request_submissions answer
             JOIN evidence_document_versions stored
               ON (stored.workspace_id, stored.document_id, stored.version)
                = (answer.workspace_id, answer.document_id, answer.document_version)
             WHERE answer.workspace_id = $1 AND answer.control_id = ANY($2) AND {accepted}
             UNION ALL
             SELECT 'record', manual.control_id, manual.title, manual.evidence_on, manual.covers_from,
                    manual.covers_to, manual.valid_until, NULL, NULL, NULL, NULL, manual.document_reference,
                    NULL, NULL, NULL, NULL, manual.document_digest, NULL, true, false, manual.id,
                    manual.control_revision, false, false, NULL, NULL
             FROM control_manual_evidence manual
             WHERE manual.workspace_id = $1 AND manual.control_id = ANY($2)
               -- An answer to a request counts once accepted, and one with a file is listed above.
               AND NOT EXISTS (
                   SELECT 1 FROM control_evidence_request_submissions answer
                   WHERE (answer.workspace_id, answer.control_id, answer.manual_evidence_id)
                       = (manual.workspace_id, manual.control_id, manual.id)
                     AND (answer.document_id IS NOT NULL OR NOT {accepted}))
             UNION ALL
             SELECT 'check', link.control_id, link.check_title, (link.checked_at AT TIME ZONE 'UTC')::date,
                    NULL, NULL, NULL, counted.result::text,
                    COALESCE(receipt.evidence->'selfReported'->>'coverage', record.coverage),
                    CASE WHEN counted.check_id <> link.check_id THEN counted.checked_at END,
                    receipt.evidence->'selfReported'->>'tokenName', link.check_id,
                    NULL, NULL, NULL, NULL, link.evidence_revision_digest, link.check_id, true,
                    receipt.tombstoned_at IS NOT NULL, link.id, link.control_revision,
                    COALESCE(record.target_id LIKE 'prowler:%', false),
                    counted.result::text = 'passed' AND {failure_deleted}, link.result::text,
                    CASE WHEN counted.result::text = 'insufficient_evidence' AND counted.check_id <> link.check_id
                         THEN (SELECT lapsed.status::text FROM checks lapsed
                               WHERE (lapsed.workspace_id, lapsed.id) = (link.workspace_id, counted.check_id)
                                 AND lapsed.status <> 'insufficient_evidence') END
             FROM control_evidence_links link
             JOIN review_evidence_receipts receipt
               ON (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
                = (link.workspace_id, link.check_id, link.evidence_revision_digest)
             {counted}
             LEFT JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (link.workspace_id, counted.check_id)
             WHERE link.workspace_id = $1 AND link.control_id = ANY($2) AND link.removed_at IS NULL
             UNION ALL
             SELECT 'scan_result', scan.control_id, scan.check_id, (scan.observed_at AT TIME ZONE 'UTC')::date,
                    NULL, NULL, NULL, scan.reported_verdict, scan.reported_coverage, NULL, NULL,
                    scan.account_id || ' ' || scan.resource_id,
                    NULL, NULL, NULL, NULL, scan.source_digest, NULL, true, false, scan.id,
                    scan.control_revision, true, false, NULL, NULL
             FROM control_prowler_evidence scan
             WHERE scan.workspace_id = $1 AND scan.control_id = ANY($2)
             UNION ALL
             SELECT 'restore_drill', link.control_id, 'Restore drill', (drill.performed_at AT TIME ZONE 'UTC')::date,
                    NULL, NULL, NULL, CASE WHEN drill.verify_recovery_passed THEN 'passed' ELSE 'failed' END, NULL, NULL, NULL,
                    'backup sha256:' || drill.source_backup_digest,
                    NULL, NULL, NULL, NULL, NULL, NULL, true, false, link.id, link.control_revision, false, false, NULL, NULL
             FROM control_restore_drill_links link
             JOIN restore_drills drill
               ON (drill.workspace_id, drill.id) = (link.workspace_id, link.restore_drill_id)
             WHERE link.workspace_id = $1 AND link.control_id = ANY($2)
         ) found
         WHERE $3::date IS NULL
            OR (COALESCE(found.covers_from, found.dated) < $4 
                AND GREATEST(COALESCE(found.covers_to, found.dated), found.valid_until) >= $3)
         ORDER BY found.control_id, found.kind, found.dated, found.position
         LIMIT $5"
    );
    let rows: Vec<Evidence> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(&member.workspace_id)
        .bind(controls)
        .bind(window.and_then(|window| window.from))
        .bind(window.map(|window| window.until))
        .bind((EVIDENCE_ROWS_MAX + 1) as i64)
        .fetch_all(connection)
        .await
        .map_err(database_unavailable)?;
    if rows.len() > EVIDENCE_ROWS_MAX {
        return Err(too_large());
    }
    Ok(rows)
}

/// SQL: how many resources the run of the check `check` left out because a member decided so.
fn left_out_of(check: &str) -> String {
    format!(
        "(SELECT count(*) FROM connector_check_left_out skipped
          WHERE (skipped.workspace_id, skipped.check_id) = ($1, {check}) AND NOT skipped.gone)"
    )
}

/// The result each of the controls' tests has now, as the control's own page reads it, with what the
/// latest run on each of its targets left out.
async fn current_tests(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<Vec<TestResult>, AppError> {
    let tests = current_tests_cte("own_tests", "$1", "$2");
    let counts = result_counts(
        "$1",
        "own.provider",
        "head.target_id",
        "run.status::text",
        "run.checked_at",
    );
    let left_out = left_out_of("head.check_id");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH {tests}, own AS (
             SELECT array_agg(control_id ORDER BY control_id) AS control_ids, title, rule_id, provider,
                    result, checked_at
             FROM own_tests
             GROUP BY title, rule_id, provider, result, checked_at
             ORDER BY rule_id, provider LIMIT $3
         )
         SELECT own.*, NULL::text AS target, NULL::text AS lapse, runs.coverage, runs.left_out
         FROM own CROSS JOIN LATERAL (
             SELECT COALESCE(sum({left_out}), 0)::bigint AS left_out,
                    (array_agg(record.coverage ORDER BY
                        array_position(ARRAY['unknown', 'partial', 'complete'], record.coverage)))[1] AS coverage
             FROM (
                 SELECT DISTINCT ON (live.target_id) live.target_id, live.check_id
                 FROM live_connector_heads live
                 WHERE (live.workspace_id, live.provider, live.rule_id) = ($1, own.provider, own.rule_id)
                   AND live.target_id NOT LIKE 'prowler:%'
                 ORDER BY live.target_id, live.checked_at DESC, live.check_id DESC
             ) head
             JOIN checks run ON (run.workspace_id, run.id) = ($1, head.check_id)
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = ($1, head.check_id)
             WHERE run.tombstoned_at IS NULL AND run.status <> 'not_applicable' AND {counts}
         ) runs
         ORDER BY own.rule_id, own.provider"
    )))
    .bind(&member.workspace_id)
    .bind(controls)
    .bind((TEST_ROWS_MAX + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// The latest result each target of the controls' tests had inside the period, as it was recorded,
/// and why it did not count any more at the end of the period, by the rule the tests' own page and
/// Trends follow. A target whose latest run found nothing to test has no result. Beside them the
/// results that would be listed had they not been deleted since.
async fn tests_within(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
    window: EvidenceWindow,
) -> Result<(Vec<TestResult>, Vec<DeletedResults>), AppError> {
    let workspace = member.workspace_id.as_str();
    // The end of the period; now while it still runs.
    let end: DateTime<Utc> = sqlx::query_scalar(
        "SELECT LEAST($1::date::timestamp AT TIME ZONE 'UTC', statement_timestamp())",
    )
    .bind(window.until)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let named: HashMap<String, Vec<i64>> =
        sqlx::query_as::<_, (String, Vec<i64>)>(sqlx::AssertSqlSafe(format!(
            "SELECT own.rule_id, array_agg(asked.id ORDER BY asked.id)
             FROM unnest($2::bigint[]) asked(id) CROSS JOIN LATERAL ({}) own
             GROUP BY own.rule_id",
            control_test_rules("$1", "asked.id", OnDay::TODAY)
        )))
        .bind(workspace)
        .bind(controls)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?
        .into_iter()
        .collect();
    let rules: Vec<&str> = named.keys().map(String::as_str).collect();
    let deleted = deleted_within(connection, workspace, &rules, window, end)
        .await
        .map_err(database_unavailable)?;
    let mut tests = recorded_within(
        connection,
        workspace,
        &rules,
        window,
        end,
        !deleted.is_empty(),
    )
    .await
    .map_err(database_unavailable)?;
    if tests.len() > TEST_ROWS_MAX {
        return Err(too_large());
    }
    judge_targets(connection, workspace, &mut tests, end)
        .await
        .map_err(database_unavailable)?;
    for test in &mut tests {
        test.control_ids = named.get(&test.rule_id).cloned().unwrap_or_default();
        test.later_deleted = deleted.iter().any(|gone| gone.may_replace(test));
    }
    let mut by_test: BTreeMap<_, DeletedResults> = BTreeMap::new();
    for gone in deleted {
        let known = by_test
            .entry((gone.rule_id.clone(), gone.provider.clone()))
            .or_insert_with(|| DeletedResults {
                control_ids: gone
                    .rule_id
                    .as_ref()
                    .and_then(|rule| named.get(rule))
                    .cloned()
                    .unwrap_or_default(),
                latest: gone.clone(),
                amount: 0,
            });
        known.amount += 1;
        if gone.checked_at > known.latest.checked_at {
            known.latest = gone;
        }
    }
    Ok((tests, by_test.into_values().collect()))
}

/// The latest run on each target of the connector tests `rules` in the period, without those that
/// found nothing to test. With `with_next`, also when each target ran next.
async fn recorded_within(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[&str],
    window: EvidenceWindow,
    end: DateTime<Utc>,
    with_next: bool,
) -> Result<Vec<TestResult>, sqlx::Error> {
    let counts = result_counts_at(
        "$1",
        "latest.provider",
        "latest.target_id",
        "latest.result",
        "latest.checked_at",
        "$4::timestamptz",
    );
    let stopped = source_gone(
        "$1",
        "latest.provider",
        "latest.checked_at",
        "$4::timestamptz",
    );
    let reported = reported_at(
        "latest.reported_at",
        &cadence_in_force("$4::timestamptz"),
        "$4::timestamptz",
    );
    let unread = unread_github_window("$1", "$4::timestamptz");
    let left_out = left_out_of("latest.check_id");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH latest AS MATERIALIZED (
             SELECT run.*, max(run.checked_at) OVER (PARTITION BY run.rule_id) AS reported_at
             FROM (
                 SELECT DISTINCT ON (record.rule_id, record.provider, record.target_id)
                        record.rule_id, record.provider, record.target_id, record.target_name, record.coverage,
                        recorded.id AS check_id, recorded.title, recorded.status::text AS result,
                        recorded.checked_at, recorded.tombstoned_at
                 FROM connector_check_records record
                 JOIN checks recorded ON (recorded.workspace_id, recorded.id) = (record.workspace_id, record.check_id)
                 WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
                   AND record.target_id NOT LIKE 'prowler:%'
                   AND recorded.checked_at >= $3::date::timestamp AT TIME ZONE 'UTC'
                   AND recorded.checked_at < $4
                 ORDER BY record.rule_id, record.provider, record.target_id, recorded.checked_at DESC, recorded.id DESC
             ) run
         )
         SELECT latest.rule_id, latest.provider, latest.title, latest.result, latest.checked_at,
                latest.coverage, latest.target_id, ARRAY[]::bigint[] AS control_ids, {left_out} AS left_out,
                -- The pull requests of a repository carry its name; the number tells them apart.
                latest.target_name || CASE WHEN latest.rule_id = $6 AND position('#' IN latest.target_id) > 0
                    THEN '#' || split_part(latest.target_id, '#', 2) ELSE '' END AS target,
                CASE WHEN NOT {counts} THEN
                         CASE WHEN latest.result <> 'passed' THEN 'target_left'
                              WHEN {stopped} THEN 'source_stopped'
                              WHEN NOT connector_result_in_time(latest.result, latest.checked_at, $4, {PASS_COUNTS_DAYS})
                                  THEN 'too_old'
                              ELSE 'target_left' END
                     WHEN latest.result <> 'passed' THEN NULL
                     WHEN EXISTS (SELECT 1 FROM custom_rules rule
                                  WHERE (rule.workspace_id, rule.id) = ($1, latest.rule_id) AND NOT {reported})
                         THEN 'too_old'
                     WHEN latest.rule_id = $6 AND {unread} THEN 'pull_requests_unread'
                END AS lapse,
                CASE WHEN $7 THEN (
                    SELECT min(run.checked_at) FROM connector_check_records later
                    JOIN checks run ON (run.workspace_id, run.id) = (later.workspace_id, later.check_id)
                    WHERE (later.workspace_id, later.provider, later.rule_id, later.target_id)
                        = ($1, latest.provider, latest.rule_id, latest.target_id)
                      AND run.checked_at > latest.checked_at
                ) END AS next_at
         FROM latest
         -- Dropped once the latest is chosen: the older result it replaced must not come back.
         WHERE latest.tombstoned_at IS NULL AND latest.result <> 'not_applicable'
         ORDER BY latest.rule_id, latest.provider, target, latest.target_id LIMIT $5"
    )))
    .bind(workspace)
    .bind(rules)
    .bind(window.from)
    .bind(end)
    .bind((TEST_ROWS_MAX + 1) as i64)
    .bind(PULL_REQUESTS.id)
    .bind(with_next)
    .fetch_all(connection)
    .await
}

/// The connector results of `rules` that were their target's latest at the end of the period and
/// have been deleted since, with those deleted before their test was kept.
async fn deleted_within(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[&str],
    window: EvidenceWindow,
    end: DateTime<Utc>,
) -> Result<Vec<DeletedResult>, sqlx::Error> {
    sqlx::query_as(
        "SELECT gone.provider, gone.rule_id, run.title, run.checked_at,
                COALESCE(gone.replaced_at, run.tombstoned_at) AS alone_until
         FROM deleted_connector_results gone
         JOIN checks run ON (run.workspace_id, run.id) = (gone.workspace_id, gone.check_id)
         WHERE gone.workspace_id = $1 AND run.tombstoned_at IS NOT NULL
           AND (gone.rule_id IS NULL OR (gone.provider IS NOT NULL AND gone.rule_id = ANY($2)))
           AND run.checked_at >= $3::date::timestamp AT TIME ZONE 'UTC' AND run.checked_at < $4
           AND (gone.replaced_at IS NULL OR gone.replaced_at >= $4)",
    )
    .bind(workspace)
    .bind(rules)
    .bind(window.from)
    .bind(end)
    .fetch_all(connection)
    .await
}

/// Says of each result that its AWS account was no longer connected at `end`, and of a pass that its
/// test had not read everything it was to read by then ([`PastTargets`]).
async fn judge_targets(
    connection: &mut PgConnection,
    workspace: &str,
    tests: &mut [TestResult],
    end: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let targets = PastTargets::load(&mut *connection, workspace).await?;
    for test in tests.iter_mut() {
        if targets.account_left(&test.provider, test, end) {
            test.lapse = Some(Lapse::TargetLeft);
        }
    }
    let is_open = |test: &TestResult| {
        test.result == "passed" && test.lapse.is_none() && !test.rule_id.starts_with(RULE_ID_PREFIX)
    };
    let rules: BTreeSet<&str> = tests
        .iter()
        .filter(|test| is_open(test))
        .map(|test| test.rule_id.as_str())
        .collect();
    if rules.is_empty() || targets.is_empty() {
        return Ok(());
    }
    let rules: Vec<&str> = rules.into_iter().collect();
    let read: Vec<LastRead> = sqlx::query_as(
        "SELECT record.provider, record.rule_id, split_part(record.target_id, '#', 1) AS target_id,
                max(run.checked_at) AS checked_at
         FROM connector_check_records record
         JOIN checks run ON (run.workspace_id, run.id) = (record.workspace_id, record.check_id)
         WHERE record.workspace_id = $1 AND record.rule_id = ANY($2)
           AND record.target_id NOT LIKE 'prowler:%'
           AND run.checked_at < $3 AND run.tombstoned_at IS NULL
         GROUP BY 1, 2, 3
         ORDER BY 1, 2",
    )
    .bind(workspace)
    .bind(&rules)
    .bind(end)
    .fetch_all(&mut *connection)
    .await?;
    let schedule: Vec<LastRead> = sqlx::query_as(
        "SELECT 'github' AS provider, $3 AS rule_id, repository_id::text AS target_id,
                max(recorded_at) AS checked_at
         FROM github_scheduled_check_runs
         WHERE workspace_id = $1 AND recorded_at < $2 GROUP BY repository_id",
    )
    .bind(workspace)
    .bind(end)
    .bind(PULL_REQUESTS.id)
    .fetch_all(connection)
    .await?;
    let scheduled: BTreeMap<&str, &LastRead> = schedule
        .iter()
        .map(|run| (run.target_id.as_str(), run))
        .collect();
    let unread: HashSet<(&str, &str)> = read
        .chunk_by(|one, other| (&one.provider, &one.rule_id) == (&other.provider, &other.rule_id))
        .filter_map(|runs| {
            let first = runs.first()?;
            let counted: Vec<&LastRead> = runs
                .iter()
                .filter(|run| !targets.account_left(&run.provider, *run, end))
                .collect();
            targets
                .leaves_unread(&first.provider, &first.rule_id, &counted, &scheduled, end)
                .then_some((first.provider.as_str(), first.rule_id.as_str()))
        })
        .collect();
    for test in tests.iter_mut() {
        if is_open(test) && unread.contains(&(test.provider.as_str(), test.rule_id.as_str())) {
            test.lapse = Some(Lapse::OthersUnread);
        }
    }
    Ok(())
}

/// Every policy that supports a control now, linked on either page.
async fn policy_links(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<Vec<PolicyLink>, AppError> {
    sqlx::query_as(
        "SELECT linked.control_id, linked.policy_id, COALESCE((
                    SELECT draft.title FROM program_policy_revisions draft
                    WHERE (draft.workspace_id, draft.policy_id) = ($1, linked.policy_id)
                    ORDER BY draft.revision DESC LIMIT 1
                ), '') AS title
         FROM (
             SELECT control_id, policy_id FROM program_policy_control_links
             WHERE workspace_id = $1 AND control_id = ANY($2) AND unlinked_at IS NULL
             UNION
             SELECT control_id, policy_id FROM control_evidence_item_records
             WHERE workspace_id = $1 AND control_id = ANY($2) AND unlinked_at IS NULL AND kind = 'policy'
         ) linked
         ORDER BY control_id, policy_id",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

async fn statement_links(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<BTreeSet<i64>, AppError> {
    let linked: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT control_id FROM control_evidence_item_records
         WHERE workspace_id = $1 AND control_id = ANY($2) AND unlinked_at IS NULL AND kind = 'statement'",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(linked.into_iter().collect())
}

/// The statement approved last, by the end of the period.
async fn statement_in_force(
    connection: &mut PgConnection,
    member: &Member,
    window: Option<EvidenceWindow>,
) -> Result<Option<Statement>, AppError> {
    sqlx::query_as(
        "SELECT record_id, version, title, evidence_on
         FROM evidence_item_record_in_force($1, NULL, $2::date::timestamp AT TIME ZONE 'UTC')",
    )
    .bind(&member.workspace_id)
    .bind(window.map(|window| window.until))
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

/// Which days the exceptions named beside a policy were in force on.
pub(super) const fn exceptions_when(window: Option<EvidenceWindow>) -> &'static str {
    if window.is_some() {
        "during the period"
    } else {
        "when the archive was made"
    }
}

async fn policies_in_force(
    connection: &mut PgConnection,
    member: &Member,
    links: &[PolicyLink],
    window: Option<EvidenceWindow>,
) -> Result<Vec<SelectedPolicy>, AppError> {
    let ids: BTreeSet<i64> = links.iter().map(|link| link.policy_id).collect();
    let ids: Vec<i64> = ids.into_iter().collect();
    if let Some(window) = window {
        return policies::in_force_texts(connection, &member.workspace_id, &ids, window).await;
    }
    let today = Utc::now().date_naive();
    let today = EvidenceWindow::period(today, today.succ_opt().ok_or_else(invalid)?);
    let mut held = policies::in_force_texts(connection, &member.workspace_id, &ids, today).await?;
    // An exception ended earlier today was in force on this day, but is not any more.
    for policy in &mut held {
        if let Some(exceptions) = &mut policy.exceptions {
            exceptions
                .retain(|exception| exception.end.is_none() && !exception.ended_by_retirement());
            policy.exception_count = exceptions.len();
        }
    }
    Ok(held)
}
