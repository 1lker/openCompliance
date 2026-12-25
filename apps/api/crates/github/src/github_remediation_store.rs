use std::num::NonZeroU64;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use sqlx::{FromRow, PgConnection, Postgres, Transaction};
use utoipa::ToSchema;

use crate::{
    access,
    evidence_store::EvidenceStore,
    github_approval::{self, ApprovalSnapshot, KNOWN_VERSIONS, Outcome},
    github_source::has_required_facts,
    github_store::{self, CaptureLocation},
    people::{PersonRef, person_sql},
};
use open_compliance_core::route_guard::ASSIGNED_WORK;

use open_compliance_core::limits::PAGE_SIZE;
const HISTORY_LIMIT: i32 = 30;

#[derive(Debug)]
pub enum Error {
    NotFound,
    InvalidProof,
    InvalidOwner,
    Conflict,
    InputStorage(sqlx::Error),
    Storage(sqlx::Error),
}

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        Self::Storage(error)
    }
}

pub(crate) struct Assignment {
    pub(crate) request_id: String,
    pub(crate) failure_run_id: i64,
    pub(crate) failure_check_id: String,
    pub(crate) owner_member_id: String,
}

pub struct Proof {
    pub run_id: i64,
    pub check_id: String,
}

pub struct VerifiedRetestProof {
    pub run_id: Option<i64>,
    pub check_id: String,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VerifiedProof {
    pub(crate) run_id: String,
    pub(crate) check_id: String,
    pub(crate) observed_at: DateTime<Utc>,
    pub(crate) verified_at: DateTime<Utc>,
    pub(crate) verified_by: String,
    /// The member `verified_by` names, by display name.
    pub(crate) verified_by_person: PersonRef,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum HistoryKind {
    Assigned,
    Verified,
}

#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct HistoryEntry {
    pub(crate) kind: HistoryKind,
    pub(crate) task_id: String,
    pub(crate) actor_member_id: String,
    pub(crate) actor: PersonRef,
    pub(crate) owner_member_id: Option<String>,
    #[schema(required = true)]
    pub(crate) owner: Option<PersonRef>,
    pub(crate) proof_run_id: Option<String>,
    pub(crate) proof_check_id: Option<String>,
    pub(crate) recorded_at: DateTime<Utc>,
}

#[derive(Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub(crate) id: String,
    pub(crate) failure_run_id: String,
    pub(crate) failure_check_id: String,
    pub(crate) observed_at: DateTime<Utc>,
    pub(crate) opened_at: DateTime<Utc>,
    pub(crate) assigned_at: DateTime<Utc>,
    pub(crate) owner_member_id: Option<String>,
    /// The owner by display name; null once the owner has left the workspace.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub(crate) owner: Option<PersonRef>,
    #[sqlx(json(nullable))]
    pub(crate) proof: Option<VerifiedProof>,
    /// Latest 30 task history entries, newest first. The full history is retained.
    #[sqlx(json)]
    pub(crate) history: Vec<HistoryEntry>,
    /// Whether this task has additional retained history beyond the entries shown.
    pub(crate) history_truncated: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Page {
    pub(crate) tasks: Vec<Task>,
    pub(crate) next_before: Option<String>,
}

const TASK_SELECT: &str = concat!(
    "SELECT task.id::text AS id, task.failure_run_id::text AS failure_run_id,
            task.failure_check_id, failure.recorded_at AS observed_at, task.opened_at,
            task.assigned_at, task.owner_member_id, ",
    person_sql!("task.workspace_id", "task.owner_member_id"),
    " AS owner,
            CASE WHEN proof.id IS NOT NULL THEN jsonb_build_object(
                'runId', proof.id::text, 'checkId', task.proof_check_id,
                'observedAt', proof.recorded_at, 'verifiedAt', task.verified_at,
                'verifiedBy', task.verified_by, 'verifiedByPerson', ",
    person_sql!("task.workspace_id", "task.verified_by"),
    "
            ) END AS proof,
            history.entries AS history, history.truncated AS history_truncated
     FROM github_remediations task
     JOIN github_scheduled_check_runs failure
       ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_run_id)
     LEFT JOIN github_scheduled_check_runs proof
       ON (proof.workspace_id, proof.id) = (task.workspace_id, task.proof_run_id)
     CROSS JOIN LATERAL (
         SELECT COALESCE(jsonb_agg(jsonb_build_object(
                    'kind', entry.kind, 'taskId', entry.task_id::text,
                    'actorMemberId', entry.actor_member_id, 'actor', ",
    person_sql!("task.workspace_id", "entry.actor_member_id"),
    ", 'ownerMemberId', entry.owner_member_id, 'owner', ",
    person_sql!("task.workspace_id", "entry.owner_member_id"),
    ",
                    'proofRunId', entry.proof_run_id::text, 'proofCheckId', entry.proof_check_id,
                    'recordedAt', entry.recorded_at
                ) ORDER BY entry.id DESC) - $2::integer, '[]'::jsonb) AS entries,
                count(*) > $2 AS truncated
         FROM (
             SELECT id, kind, task_id, actor_member_id, owner_member_id, proof_run_id,
                    proof_check_id, recorded_at
             FROM github_remediation_history
             WHERE (workspace_id, task_id) = (task.workspace_id, task.id)
               AND kind IN ('assigned', 'verified')
             ORDER BY id DESC LIMIT ($2 + 1)
         ) entry
     ) history
     WHERE task.workspace_id = $1"
);

pub(crate) async fn read(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    before: Option<i64>,
) -> Result<Page, Error> {
    // Exclude tasks closed without proof (`verified_at IS NOT NULL AND proof_run_id IS NULL`):
    // this legacy endpoint derives closure from `proof IS NOT NULL`, so returning them would make
    // callers render them as open and offer proof verification that fails with 409 Conflict.
    let mut tasks = sqlx::query_as::<_, Task>(sqlx::AssertSqlSafe(format!(
        "{TASK_SELECT} AND (task.verified_at IS NULL OR task.proof_run_id IS NOT NULL)
         AND ($3::bigint IS NULL OR task.id < $3) ORDER BY task.id DESC LIMIT $4"
    )))
    .bind(workspace)
    .bind(HISTORY_LIMIT)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut **tx)
    .await?;
    let next_before = if tasks.len() > PAGE_SIZE {
        tasks.truncate(PAGE_SIZE);
        tasks.last().map(|task| task.id.clone())
    } else {
        None
    };
    Ok(Page { tasks, next_before })
}

pub(crate) async fn assign(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    actor: &str,
    input: Assignment,
) -> Result<Task, Error> {
    // Serialize reuse of a request ID before checking its original payload.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('github-remediation-assignment'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await?;
    let prior = sqlx::query_as::<_, (i64, bool)>(
        "SELECT entry.task_id, (task.failure_run_id, task.failure_check_id, entry.owner_member_id) =
                              ($4, $5, $6) AS matches
         FROM github_remediation_assignment_receipts entry
         JOIN github_remediations task
           ON (task.workspace_id, task.id) = (entry.workspace_id, entry.task_id)
         WHERE entry.workspace_id = $1 AND entry.actor_member_id = $2 AND entry.request_id = $3",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .bind(input.failure_run_id)
    .bind(&input.failure_check_id)
    .bind(&input.owner_member_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id, matches)) = prior {
        return if matches {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }

    // Follow the canonical evidence-retention lock order
    // (L2(S, CR) -> CR.0 checks FOR SHARE -> CR.2 remediation_tasks) documented in
    // `open_compliance_audit::evidence_retention::engine` so assignment serializes cleanly
    // against retention runs, DSR erasure, verification, and retest linking.
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
         )",
    )
    .bind(workspace)
    .execute(&mut **tx)
    .await?;

    let failure = sqlx::query_scalar::<_, bool>(
        "SELECT true FROM github_scheduled_check_run_checks link
         JOIN github_scheduled_check_runs run
           ON (run.workspace_id, run.id) = (link.workspace_id, link.run_id)
         JOIN checks c ON (c.workspace_id, c.id) = (link.workspace_id, link.check_id)
         WHERE link.workspace_id = $1 AND link.run_id = $2 AND link.check_id = $3
           AND run.outcome = 'failed' AND c.status = 'failed'
           AND c.tombstoned_at IS NULL
           -- No run could prove a fix in a repository out of scope, so no task opens there. One
           -- that is open can still change hands until it is closed.
           AND (NOT connector_repository_left(
                    run.workspace_id, 'github', run.repository_id::text || '#', 'failed',
                    c.checked_at, statement_timestamp())
                OR EXISTS (
                    SELECT 1 FROM github_remediations task
                    WHERE (task.workspace_id, task.failure_run_id, task.failure_check_id)
                          = (link.workspace_id, link.run_id, link.check_id)
                      AND task.verified_at IS NULL))
         FOR SHARE OF c",
    )
    .bind(workspace)
    .bind(input.failure_run_id)
    .bind(&input.failure_check_id)
    .fetch_optional(&mut **tx)
    .await?
    .unwrap_or(false);
    if !failure {
        return Err(Error::NotFound);
    }
    // The owner is a member the matrix lets fix assigned work, as for every remediation task.
    let owner = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(format!(
        "SELECT true FROM workspace_members member
         WHERE member.workspace_id = $1 AND member.member_id = $2 AND {}
         FOR SHARE",
        ASSIGNED_WORK.member_sql("member")
    )))
    .bind(workspace)
    .bind(&input.owner_member_id)
    .fetch_optional(&mut **tx)
    .await?;
    if owner.is_none() {
        return Err(Error::InvalidOwner);
    }

    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO github_remediations
             (workspace_id, failure_run_id, failure_check_id, owner_member_id, opened_by, assigned_by)
         VALUES ($1, $2, $3, $4, $5, $5)
         ON CONFLICT (workspace_id, failure_check_id) DO UPDATE
         SET owner_member_id = excluded.owner_member_id, assigned_by = excluded.assigned_by,
             assigned_at = statement_timestamp()
         WHERE github_remediations.failure_run_id = excluded.failure_run_id
           AND github_remediations.owner_member_id IS DISTINCT FROM excluded.owner_member_id
           AND github_remediations.verified_at IS NULL
         RETURNING id",
    )
    .bind(workspace)
    .bind(input.failure_run_id)
    .bind(&input.failure_check_id)
    .bind(&input.owner_member_id)
    .bind(actor)
    .fetch_optional(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    let id = match id {
        Some(id) => {
            sqlx::query(
                "INSERT INTO github_remediation_history
                     (workspace_id, task_id, kind, actor_member_id, owner_member_id)
                 VALUES ($1, $2, 'assigned', $3, $4)",
            )
            .bind(workspace)
            .bind(id)
            .bind(actor)
            .bind(&input.owner_member_id)
            .execute(&mut **tx)
            .await
            .map_err(Error::InputStorage)?;
            access::event(
                tx,
                workspace,
                actor,
                "github_remediation_assigned",
                Some(&input.failure_check_id),
            )
            .await?;
            id
        }
        None => sqlx::query_scalar(
            "SELECT id FROM github_remediations
             WHERE workspace_id = $1 AND failure_run_id = $2
               AND failure_check_id = $3 AND owner_member_id = $4
               AND (verified_at IS NULL OR proof_run_id IS NOT NULL)",
        )
        .bind(workspace)
        .bind(input.failure_run_id)
        .bind(&input.failure_check_id)
        .bind(&input.owner_member_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(Error::Conflict)?,
    };
    sqlx::query(
        "INSERT INTO github_remediation_assignment_receipts
             (workspace_id, task_id, actor_member_id, owner_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(&input.owner_member_id)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    task(tx, workspace, id).await
}

async fn task(tx: &mut Transaction<'_, Postgres>, workspace: &str, id: i64) -> Result<Task, Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{TASK_SELECT} AND task.id = $3"
    )))
    .bind(workspace)
    .bind(HISTORY_LIMIT)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)
}

#[derive(FromRow)]
struct RunCapture {
    repository_id: String,
    repository: String,
    window_from: DateTime<Utc>,
    due_at: DateTime<Utc>,
    #[sqlx(flatten)]
    location: CaptureLocation,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredCapture {
    format_version: u8,
    source: Option<IgnoredAny>,
    repository_id: NonZeroU64,
    pull_request: NonZeroU64,
    evaluation: RecordedDecision,
    snapshot: ApprovalSnapshot,
    review_failure: Option<IgnoredAny>,
    dismissal_failure: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordedDecision {
    rule_version: String,
    outcome: Outcome,
}

fn evidence_unavailable() -> Error {
    Error::Storage(sqlx::Error::Protocol(
        "stored GitHub remediation evidence is unavailable".into(),
    ))
}

impl RunCapture {
    async fn verified_merge(
        self,
        evidence_store: Option<&EvidenceStore>,
        check_id: &str,
        outcome: Outcome,
    ) -> Result<(NonZeroU64, DateTime<Utc>), Error> {
        let document = self
            .location
            .read(evidence_store)
            .await
            .map_err(|_| evidence_unavailable())?;
        if document
            .get("repository")
            .and_then(serde_json::Value::as_str)
            != Some(self.repository.as_str())
        {
            return Err(evidence_unavailable());
        }
        let (record_id, document) =
            github_store::capture_identity(document).map_err(|_| evidence_unavailable())?;
        if record_id != check_id {
            return Err(evidence_unavailable());
        }
        let record: StoredCapture =
            serde_json::from_value(document).map_err(|_| evidence_unavailable())?;
        let merge = record.snapshot.merged_at.ok_or(Error::InvalidProof)?;
        let evaluated = github_approval::evaluate(&record.snapshot);
        if record.format_version != 1
            || record.source.is_some()
            || record.repository_id.to_string() != self.repository_id
            || record.evaluation.rule_version != evaluated.rule_version
            || record.evaluation.outcome != outcome
            || evaluated.outcome != outcome
            || (outcome == Outcome::Passed && !has_required_facts(&record.snapshot))
            || record.review_failure.is_some()
            || record.dismissal_failure.is_some()
            || !(self.window_from..self.due_at).contains(&merge)
        {
            return Err(Error::InvalidProof);
        }
        Ok((record.pull_request, merge))
    }
}

/// Whether a remediation task of the failed check has a passing retest an exception can link: what
/// [`peek_verified_retest`] finds for one of its tasks.
pub async fn has_verified_retest(
    connection: &mut PgConnection,
    workspace: &str,
    failure_check_id: &str,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM remediation_tasks task
             WHERE task.workspace_id = $1 AND task.failure_check_id = $2
               AND task.source_kind IN ('connector_check', 'github_scheduled_check')
               AND (task.proof_check_id IS NOT NULL
                    OR (task.source_kind = 'connector_check' AND task.verified_at IS NULL
                        AND task.closure_note IS NULL
                        AND connector_check_fixed_by(task.workspace_id, task.failure_check_id) IS NOT NULL)))",
    )
    .bind(workspace)
    .bind(failure_check_id)
    .fetch_one(connection)
    .await
}

pub async fn peek_verified_retest(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    failure_check_id: &str,
) -> Result<Option<VerifiedRetestProof>, Error> {
    let (run_id, check_id): (Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT task.proof_run_id,
                COALESCE(
                    task.proof_check_id,
                    CASE WHEN task.source_kind = 'connector_check'
                              AND task.verified_at IS NULL
                              AND task.closure_note IS NULL
                         THEN connector_check_fixed_by(task.workspace_id, task.failure_check_id)
                    END
                )
         FROM remediation_tasks task
         WHERE task.workspace_id = $1 AND task.id = $2
           AND task.source_kind IN ('connector_check', 'github_scheduled_check')
           AND task.failure_check_id = $3",
    )
    .bind(workspace)
    .bind(id)
    .bind(failure_check_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    Ok(check_id.map(|check_id| VerifiedRetestProof { run_id, check_id }))
}

pub async fn lock_verified_retest(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    failure_check_id: &str,
) -> Result<Option<VerifiedRetestProof>, Error> {
    let (run_id, check_id): (Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT task.proof_run_id,
                COALESCE(
                    task.proof_check_id,
                    CASE WHEN task.source_kind = 'connector_check'
                              AND task.verified_at IS NULL
                              AND task.closure_note IS NULL
                         THEN connector_check_fixed_by(task.workspace_id, task.failure_check_id)
                    END
                )
         FROM remediation_tasks task
         WHERE task.workspace_id = $1 AND task.id = $2
           AND task.source_kind IN ('connector_check', 'github_scheduled_check')
           AND task.failure_check_id = $3
         FOR SHARE OF task",
    )
    .bind(workspace)
    .bind(id)
    .bind(failure_check_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    Ok(check_id.map(|check_id| VerifiedRetestProof { run_id, check_id }))
}

pub(crate) async fn verify(
    tx: &mut Transaction<'_, Postgres>,
    evidence_store: Option<&EvidenceStore>,
    workspace: &str,
    actor: &str,
    id: i64,
    input: Proof,
) -> Result<Task, Error> {
    // Unlocked lookup of the immutable failure_check_id so missing / cross-workspace tasks
    // return 404 without waiting on L2(X, CR).
    let failure_check_id: String = sqlx::query_scalar(
        "SELECT failure_check_id FROM github_remediations WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;

    // Follow the canonical evidence-retention lock order
    // (L2(S, CR) -> CR.0 checks FOR SHARE -> CR.2 remediation_tasks FOR UPDATE) documented in
    // `open_compliance_audit::evidence_retention::engine`.
    sqlx::query(
        "SELECT pg_advisory_xact_lock_shared(
             hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
         )",
    )
    .bind(workspace)
    .execute(&mut **tx)
    .await?;

    // Pre-lock both checks in canonical COLLATE "C" ASC order (CR.0) without failing if fewer
    // than 2 rows exist, preserving 200 replay, 409 conflict, and 409 invalid proof semantics
    // once the remediation row (CR.2) is locked below.
    sqlx::query(
        "SELECT id FROM checks
         WHERE workspace_id = $1 AND id = ANY($2::text[])
         ORDER BY id COLLATE \"C\" ASC
         FOR SHARE",
    )
    .bind(workspace)
    .bind([failure_check_id.as_str(), input.check_id.as_str()].as_slice())
    .execute(&mut **tx)
    .await?;

    let (verified_at, has_fix_document): (Option<DateTime<Utc>>, bool) = sqlx::query_as(
        "SELECT verified_at, fix_document_id IS NOT NULL FROM remediation_tasks
         WHERE workspace_id = $1 AND id = $2 AND failure_run_id IS NOT NULL FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(Error::NotFound)?;
    // Read the joined history after acquiring the lock, in a fresh statement snapshot.
    let current = task(tx, workspace, id).await?;
    if let Some(proof) = &current.proof {
        return if proof.run_id == input.run_id.to_string() && proof.check_id == input.check_id {
            Ok(current)
        } else {
            Err(Error::Conflict)
        };
    }
    if verified_at.is_some() || has_fix_document {
        return Err(Error::Conflict);
    }

    // Confirm the scoped run and check links before reading stored evidence.
    let captures = sqlx::query_as::<_, RunCapture>(
        "SELECT run.repository_id::text, receipt.repository, run.window_from, run.due_at,
                capture.record, capture.artifact_digest
         FROM github_remediations task
         JOIN github_scheduled_check_runs failure
           ON (failure.workspace_id, failure.id) = (task.workspace_id, task.failure_run_id)
         JOIN github_scheduled_check_runs proof
           ON proof.workspace_id = failure.workspace_id AND proof.id = $3
          AND proof.installation_id = failure.installation_id AND proof.repository_id = failure.repository_id
          AND proof.rule_version = ANY($5) AND proof.due_at > failure.due_at
          AND proof.recorded_at > failure.recorded_at AND proof.outcome = 'passed' AND proof.complete
         JOIN github_scheduled_check_run_checks proof_link
           ON (proof_link.workspace_id, proof_link.run_id, proof_link.check_id) =
              (proof.workspace_id, proof.id, $4)
         JOIN github_scheduled_check_runs run
           ON run.workspace_id = task.workspace_id AND run.id IN (failure.id, proof.id)
         JOIN checks receipt
           ON receipt.workspace_id = run.workspace_id
          AND receipt.id = CASE WHEN run.id = failure.id THEN task.failure_check_id ELSE proof_link.check_id END
          AND receipt.status = CASE WHEN run.id = failure.id THEN 'failed'::check_status ELSE 'passed'::check_status END
         LEFT JOIN github_change_captures capture
           ON (capture.workspace_id, capture.check_id) = (receipt.workspace_id, receipt.id)
         WHERE task.workspace_id = $1 AND task.id = $2 AND failure.rule_version = ANY($5)
           AND task.failure_check_id <> $4
         ORDER BY run.due_at",
    )
    .bind(workspace)
    .bind(id)
    .bind(input.run_id)
    .bind(&input.check_id)
    .bind(KNOWN_VERSIONS.as_slice())
    .fetch_all(&mut **tx)
    .await?;
    let [failure, proof]: [RunCapture; 2] = captures.try_into().map_err(|_| Error::InvalidProof)?;
    let (failed_pr, failed_merge) = failure
        .verified_merge(evidence_store, &current.failure_check_id, Outcome::Failed)
        .await?;
    let (proof_pr, proof_merge) = proof
        .verified_merge(evidence_store, &input.check_id, Outcome::Passed)
        .await?;
    if proof_pr == failed_pr || proof_merge <= failed_merge {
        return Err(Error::InvalidProof);
    }

    sqlx::query(
        "UPDATE github_remediations
         SET proof_run_id = $3, proof_check_id = $4, verified_by = $5, verified_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(input.run_id)
    .bind(&input.check_id)
    .bind(actor)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    sqlx::query(
        "INSERT INTO github_remediation_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, proof_run_id, proof_check_id)
         VALUES ($1, $2, 'verified', $3, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(&current.owner_member_id)
    .bind(input.run_id)
    .bind(&input.check_id)
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    access::event(
        tx,
        workspace,
        actor,
        "github_remediation_verified",
        Some(&input.check_id),
    )
    .await?;
    task(tx, workspace, id).await
}
