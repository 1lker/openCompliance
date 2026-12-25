//! Reads what an archive holds: the controls, the evidence attached to them, the results of their
//! automated tests and the policies in force, each only as far as the member may open it.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{FromRow, PgConnection};

use super::{Subject, too_large};
use crate::{
    AppError,
    access::Member,
    audit_engagement::{
        period::EvidenceWindow,
        policies::{self, SelectedPolicy},
    },
    control_register::{
        self,
        evidence_schedule::{OnDay, control_test_rules, current_tests_cte},
        manual_evidence::ACCEPTING_DECISIONS,
    },
    errors::{database_unavailable, invalid},
    evidence_documents::readable_sql,
    handoff_package::package::{PackageDocument, document_path, policy_path},
    people::person_json,
    route_guard::READ_POLICIES,
};

/// Most pieces of evidence one archive lists; more ask for a shorter period or a single control.
const EVIDENCE_ROWS_MAX: usize = 10_000;
/// Most automated test results one archive lists.
const TEST_ROWS_MAX: usize = 50_000;

#[derive(FromRow)]
pub(super) struct Control {
    pub(super) id: i64,
    pub(super) title: String,
    pub(super) applicability: String,
    pub(super) owner: String,
    /// The framework's requirements the control is mapped to; empty for a single control's archive.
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
    /// Absent for a file the member may not open.
    pub(super) title: Option<String>,
    pub(super) dated: NaiveDate,
    pub(super) covers_from: Option<NaiveDate>,
    pub(super) covers_to: Option<NaiveDate>,
    pub(super) valid_until: Option<NaiveDate>,
    pub(super) result: Option<String>,
    pub(super) reference: Option<String>,
    document_id: Option<i64>,
    document_version: Option<i32>,
    file_name: Option<String>,
    size_bytes: Option<i64>,
    /// The stored file's digest, or the digest of the attached check result.
    digest: Option<String>,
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
                self.file_name.as_deref().unwrap_or_default(),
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

/// The archive path of an attached check result.
pub(super) fn check_path(digest: &str) -> String {
    format!("checks/{}.json", digest.trim_start_matches("sha256:"))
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
}

pub(super) struct Collected {
    pub(super) controls: Vec<Control>,
    pub(super) evidence: Vec<Evidence>,
    pub(super) tests: Vec<TestResult>,
    /// The linked policies' revisions in force, once each; empty when the member may not open them.
    pub(super) policies: Vec<SelectedPolicy>,
    /// Which control each linked policy supports.
    pub(super) policy_links: Vec<(i64, i64)>,
    pub(super) opens_policies: bool,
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

    /// Files and policy texts named as left out.
    pub(super) fn left_out(&self) -> usize {
        let files = self
            .evidence
            .iter()
            .filter(|evidence| matches!(evidence.place(), Place::Deleted | Place::NotOpenToMember))
            .count();
        let policies = if self.opens_policies {
            0
        } else {
            let linked: BTreeSet<i64> = self.policy_links.iter().map(|(_, id)| *id).collect();
            linked.len()
        };
        files + policies
    }

    /// The archive paths of the policies that support a control.
    pub(super) fn policies_of(&self, control: i64) -> impl Iterator<Item = &SelectedPolicy> {
        let linked: BTreeSet<String> = self
            .policy_links
            .iter()
            .filter(|(id, _)| *id == control)
            .map(|(_, policy)| policy.to_string())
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
    let tests = match window {
        None => current_tests(connection, member, &ids).await?,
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
    Ok(Collected {
        controls,
        evidence,
        tests,
        policies,
        policy_links,
        opens_policies,
    })
}

async fn controls(
    connection: &mut PgConnection,
    member: &Member,
    subject: &Subject,
) -> Result<Vec<Control>, AppError> {
    let definitions = control_register::current_control_definitions_including_retired();
    let owner = person_json("$1", "current.definition->>'ownerMemberId'");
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
        Subject::Control { id, .. } => ("''::text", "", "current.id = $2", *id),
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT current.id, current.definition->>'title' AS title,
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

/// Everything attached to the controls now. A period keeps the evidence that is about one of its
/// days: a stretch of days that overlaps it, or else its own date.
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
    let query = format!(
        "SELECT found.* FROM (
             SELECT 'document' AS kind, pin.control_id, CASE WHEN {pin_readable} THEN document.title END AS title,
                    pin.evidence_on AS dated, NULL::date AS covers_from, NULL::date AS covers_to,
                    NULL::date AS valid_until, NULL::text AS result, NULL::text AS reference,
                    pin.document_id, pin.document_version, stored.file_name, stored.size_bytes,
                    stored.content_digest AS digest, NULL::text AS check_id, {pin_readable} AS readable,
                    stored.tombstoned_at IS NOT NULL AS deleted, pin.id AS position
             FROM control_document_pins pin
             JOIN evidence_documents document
               ON (document.workspace_id, document.id) = (pin.workspace_id, pin.document_id)
             JOIN evidence_document_versions stored
               ON (stored.workspace_id, stored.document_id, stored.version)
                = (pin.workspace_id, pin.document_id, pin.document_version)
             WHERE pin.workspace_id = $1 AND pin.control_id = ANY($2) AND pin.removed_at IS NULL
             UNION ALL
             SELECT 'request_answer', answer.control_id, CASE WHEN {answer_readable} THEN answer.title END,
                    answer.evidence_on, answer.covers_from, answer.covers_to, answer.valid_until, NULL,
                    CASE WHEN {answer_readable} THEN answer.document_reference END,
                    answer.document_id, answer.document_version, stored.file_name, stored.size_bytes,
                    stored.content_digest, NULL, {answer_readable}, stored.tombstoned_at IS NOT NULL,
                    answer.evidence_request_id
             FROM control_evidence_request_submissions answer
             JOIN evidence_document_versions stored
               ON (stored.workspace_id, stored.document_id, stored.version)
                = (answer.workspace_id, answer.document_id, answer.document_version)
             WHERE answer.workspace_id = $1 AND answer.control_id = ANY($2) AND {accepted}
             UNION ALL
             SELECT 'record', manual.control_id, manual.title, manual.evidence_on, manual.covers_from,
                    manual.covers_to, manual.valid_until, NULL, manual.document_reference,
                    NULL, NULL, NULL, NULL, NULL, NULL, true, false, manual.id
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
                    NULL, NULL, NULL, link.result::text, link.check_id,
                    NULL, NULL, NULL, NULL, link.evidence_revision_digest, link.check_id, true,
                    receipt.tombstoned_at IS NOT NULL, link.id
             FROM control_evidence_links link
             JOIN review_evidence_receipts receipt
               ON (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
                = (link.workspace_id, link.check_id, link.evidence_revision_digest)
             WHERE link.workspace_id = $1 AND link.control_id = ANY($2) AND link.removed_at IS NULL
             UNION ALL
             SELECT 'scan_result', scan.control_id, scan.check_id, (scan.observed_at AT TIME ZONE 'UTC')::date,
                    NULL, NULL, NULL, scan.reported_verdict, scan.account_id || ' ' || scan.resource_id,
                    NULL, NULL, NULL, NULL, NULL, NULL, true, false, scan.id
             FROM control_prowler_evidence scan
             WHERE scan.workspace_id = $1 AND scan.control_id = ANY($2)
             UNION ALL
             SELECT 'restore_drill', link.control_id, 'Restore drill', (drill.performed_at AT TIME ZONE 'UTC')::date,
                    NULL, NULL, NULL, CASE WHEN drill.verify_recovery_passed THEN 'passed' ELSE 'failed' END,
                    'backup sha256:' || drill.source_backup_digest,
                    NULL, NULL, NULL, NULL, NULL, NULL, true, false, link.id
             FROM control_restore_drill_links link
             JOIN restore_drills drill
               ON (drill.workspace_id, drill.id) = (link.workspace_id, link.restore_drill_id)
             WHERE link.workspace_id = $1 AND link.control_id = ANY($2)
         ) found
         WHERE $3::date IS NULL
            OR (COALESCE(found.covers_from, found.dated) < $4 AND COALESCE(found.covers_to, found.dated) >= $3)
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

/// The result each of the controls' tests has now, as the control's own page reads it.
async fn current_tests(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<Vec<TestResult>, AppError> {
    let tests = current_tests_cte("own_tests", "$1", "$2");
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH {tests}
         SELECT array_agg(control_id ORDER BY control_id) AS control_ids, title, rule_id, provider,
                NULL::text AS target, result, checked_at
         FROM own_tests
         GROUP BY title, rule_id, provider, result, checked_at
         ORDER BY rule_id, provider LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(controls)
    .bind((TEST_ROWS_MAX + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// The latest result each target of the controls' tests had inside the period, as it was recorded.
async fn tests_within(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
    window: EvidenceWindow,
) -> Result<Vec<TestResult>, AppError> {
    let rules = control_test_rules("$1", "asked.id", OnDay::TODAY);
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH named AS MATERIALIZED (
             SELECT own.rule_id, array_agg(asked.id ORDER BY asked.id) AS control_ids
             FROM unnest($2::bigint[]) asked(id) CROSS JOIN LATERAL ({rules}) own
             GROUP BY own.rule_id
         )
         SELECT latest.*, named.control_ids FROM (
             SELECT DISTINCT ON (record.rule_id, record.provider, record.target_id)
                    record.rule_id, record.provider, record.target_name AS target, recorded.title,
                    recorded.status::text AS result, recorded.checked_at
             FROM connector_check_records record
             JOIN checks recorded ON (recorded.workspace_id, recorded.id) = (record.workspace_id, record.check_id)
             WHERE record.workspace_id = $1 AND record.rule_id IN (SELECT rule_id FROM named)
               AND record.target_id NOT LIKE 'prowler:%'
               AND recorded.checked_at >= $3::date::timestamp AT TIME ZONE 'UTC'
               AND recorded.checked_at < $4::date::timestamp AT TIME ZONE 'UTC'
               AND recorded.tombstoned_at IS NULL AND recorded.status::text <> 'not_applicable'
             ORDER BY record.rule_id, record.provider, record.target_id, recorded.checked_at DESC, recorded.id DESC
         ) latest JOIN named USING (rule_id)
         ORDER BY latest.rule_id, latest.provider, latest.target LIMIT $5"
    )))
    .bind(&member.workspace_id)
    .bind(controls)
    .bind(window.from)
    .bind(window.until)
    .bind((TEST_ROWS_MAX + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// `(control, policy)` for every policy that supports a control now, linked on either page.
async fn policy_links(
    connection: &mut PgConnection,
    member: &Member,
    controls: &[i64],
) -> Result<Vec<(i64, i64)>, AppError> {
    sqlx::query_as(
        "SELECT control_id, policy_id FROM program_policy_control_links
         WHERE workspace_id = $1 AND control_id = ANY($2) AND unlinked_at IS NULL
         UNION
         SELECT control_id, policy_id FROM control_evidence_item_records
         WHERE workspace_id = $1 AND control_id = ANY($2) AND unlinked_at IS NULL AND kind = 'policy'
         ORDER BY control_id, policy_id",
    )
    .bind(&member.workspace_id)
    .bind(controls)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

async fn policies_in_force(
    connection: &mut PgConnection,
    member: &Member,
    links: &[(i64, i64)],
    window: Option<EvidenceWindow>,
) -> Result<Vec<SelectedPolicy>, AppError> {
    let window = match window {
        Some(window) => window,
        None => {
            let today = Utc::now().date_naive();
            EvidenceWindow::period(today, today.succ_opt().ok_or_else(invalid)?)
        }
    };
    let ids: BTreeSet<i64> = links.iter().map(|(_, policy)| *policy).collect();
    let ids: Vec<i64> = ids.into_iter().collect();
    policies::in_force_texts(connection, &member.workspace_id, &ids, window).await
}
