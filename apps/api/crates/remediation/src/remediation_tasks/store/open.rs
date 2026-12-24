use std::num::NonZeroU64;

use chrono::NaiveDate;
use open_compliance_core::workspace_periods;
use sqlx::{Postgres, Transaction};

use super::{
    models::RemediationTask,
    queries::{source, task},
    sql::{ONE_TASK_PER_CONTROL_REVIEW, ONE_TASK_PER_VENDOR_FINDING, SUBJECT_LOCK},
    types::{Error, Opening, REMEDIATION_OWNERS, Severity, SourceKind},
};
use crate::{
    access::{self, Member},
    checks::{TASK_OPEN, on_earlier_failure},
    control_register::date_overdue,
    github_inventory,
    notices::{self, Change},
};

/// The severity and due dates recorded with the opening assignment of a task.
struct OpeningTerms<'a> {
    severity: Severity,
    default_due_on: NaiveDate,
    due_on: NaiveDate,
    due_reason: Option<&'a str>,
}

/// Opens the task of a source's subject, or returns the subject's open task. A later failure of
/// the same subject never opens a second task; a different owner reassigns it, and its severity
/// and due date stay fixed. Without a chosen date the task is due on the severity's default; a
/// different date needs a reason, and no task starts overdue.
pub(crate) async fn open(
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    input: Opening,
    github_installation: Option<NonZeroU64>,
) -> Result<RemediationTask, Error> {
    let workspace = member.workspace_id.as_str();
    let actor = member.member_id.as_str();
    // Serialize reuse of a request ID before comparing its original payload.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended(
             jsonb_build_array('remediation-assignment'::text, $1::text, $2::text, $3::text)::text, 0
         ))",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .execute(&mut **tx)
    .await?;
    let prior = sqlx::query_as::<
        _,
        (
            i64,
            SourceKind,
            String,
            String,
            Option<Severity>,
            Option<NaiveDate>,
            Option<String>,
        ),
    >(
        "SELECT entry.task_id, task.source_kind, task.source_id, entry.owner_member_id, task.severity,
                task.due_on, task.due_reason
         FROM remediation_task_requests entry
         JOIN remediation_tasks task ON (task.workspace_id, task.id) = (entry.workspace_id, entry.task_id)
         WHERE entry.workspace_id = $1 AND entry.actor_member_id = $2 AND entry.request_id = $3",
    )
    .bind(workspace)
    .bind(actor)
    .bind(&input.request_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id, kind, source, owner, severity, due_on, due_reason)) = prior {
        let requested = sqlx::query_scalar::<_, Option<String>>(
            "SELECT CASE WHEN $2 = 'connector_check' THEN connector_check_subject($1, $3) ELSE $3 END",
        )
        .bind(workspace)
        .bind(input.source_kind)
        .bind(&input.source_id)
        .fetch_one(&mut **tx)
        .await?;
        let matches_kind = kind == input.source_kind
            || (input.source_kind == SourceKind::ConnectorCheck
                && kind == SourceKind::GithubScheduledCheck);
        let matches_source = requested.as_deref() == Some(source.as_str())
            || (input.source_kind == SourceKind::ConnectorCheck
                && kind == SourceKind::GithubScheduledCheck
                && source == input.source_id);
        let matches_severity = match severity {
            Some(saved) => input.severity.is_none_or(|requested| requested == saved),
            None => input.severity.is_none(),
        };
        return if matches_kind
            && matches_source
            && owner == input.owner_member_id
            && matches_severity
            && input.due_on.is_none_or(|due| due_on == Some(due))
            && input
                .due_reason
                .as_ref()
                .is_none_or(|reason| due_reason.as_ref() == Some(reason))
        {
            task(tx, workspace, id).await
        } else {
            Err(Error::Conflict)
        };
    }
    // Follow the canonical evidence-retention lock order (L2(S, CR) -> checks FOR SHARE)
    // documented in `open_compliance_audit::evidence_retention::engine` so task opening
    // serializes cleanly against retention runs and DSR erasure.
    if matches!(
        input.source_kind,
        SourceKind::ConnectorCheck | SourceKind::ReviewDisposition
    ) {
        sqlx::query(
            "SELECT pg_advisory_xact_lock_shared(
                 hashtextextended('evidence-retention-lifecycle:' || $1 || ':connector_receipts', 0)
             )",
        )
        .bind(workspace)
        .execute(&mut **tx)
        .await?;
    }
    let found = source(
        tx,
        workspace,
        input.source_kind,
        &input.source_id,
        github_installation,
    )
    .await?;
    if access::require_admitted_member(tx, workspace, &input.owner_member_id, &REMEDIATION_OWNERS)
        .await
        .is_err()
    {
        return Err(Error::InvalidOwner);
    }
    sqlx::query(SUBJECT_LOCK)
        .bind(workspace)
        .bind(input.source_kind)
        .bind(&found.subject)
        .execute(&mut **tx)
        .await?;
    if input.source_kind == SourceKind::ConnectorCheck {
        sqlx::query(
            "SELECT pg_advisory_xact_lock(hashtextextended(
                 jsonb_build_array('remediation-check'::text, $1::text, $2::text)::text, 0
             ))",
        )
        .bind(workspace)
        .bind(&input.source_id)
        .execute(&mut **tx)
        .await?;
    }
    let organization_rules = github_inventory::organization_rule_ids();
    let existing = sqlx::query_as::<
        _,
        (
            i64,
            Option<Severity>,
            Option<NaiveDate>,
            Option<String>,
            Option<String>,
            bool,
        ),
    >(sqlx::AssertSqlSafe(format!(
        "SELECT task.id, task.severity, task.due_on, task.due_reason, task.owner_member_id,
                task.fixed_at IS NOT NULL
         FROM remediation_tasks task
         WHERE task.workspace_id = $1
           AND (
               (task.source_kind = $2 AND task.source_id = $3)
               OR ($2 = 'connector_check'
                   AND task.source_kind IN ('connector_check', 'github_scheduled_check')
                   AND task.failure_check_id = $6)
           )
           AND {TASK_OPEN}
           AND NOT ($2 = 'connector_check' AND {earlier})
           AND {current_org}
         -- A task on an earlier failure may be open beside a newer one: the check's own comes first.
         ORDER BY (task.failure_check_id = $6) DESC NULLS LAST, task.id DESC LIMIT 1 FOR UPDATE",
        earlier = on_earlier_failure("task", "$6"),
        current_org = github_inventory::current_organization_check(
            "task.workspace_id",
            "task.failure_check_id",
            "$4",
            "$5",
        ),
    )))
    .bind(workspace)
    .bind(input.source_kind)
    .bind(&found.subject)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .bind(&input.source_id)
    .fetch_optional(&mut **tx)
    .await?;
    let mut newly_assigned = true;
    let id = match existing {
        // The job that follows failing tests leaves an open task as it is: its owner was chosen.
        Some((id, ..)) if input.automatic => return task(tx, workspace, id).await,
        // Asking for the owner the task has by now overwrites nobody.
        ref open
            if input
                .expected_owner_member_id
                .as_deref()
                .is_some_and(|expected| {
                    let owner = open.as_ref().and_then(|(.., owner, _)| owner.as_deref());
                    owner.unwrap_or_default() != expected
                        && owner != Some(input.owner_member_id.as_str())
                }) =>
        {
            return Err(Error::OwnerChanged);
        }
        None => {
            let severity = input.severity.ok_or(Error::SeverityRequired)?;
            // Re-evaluate connector-check eligibility and earliest failure after SUBJECT_LOCK and
            // the FOR UPDATE scan on open tasks: under Read Committed, if a concurrent
            // `store::close` just settled the open task without proof, this fresh statement
            // snapshot observes that closure and refuses reopening (PostgreSQL docs:
            // https://www.postgresql.org/docs/current/transaction-iso.html#XACT-READ-COMMITTED).
            let found = if input.source_kind == SourceKind::ConnectorCheck {
                source(
                    tx,
                    workspace,
                    input.source_kind,
                    &input.source_id,
                    github_installation,
                )
                .await?
            } else {
                found
            };
            if found.left_behind {
                return Err(Error::NotEligible);
            }
            let periods = workspace_periods::read(tx, workspace).await?;
            let default_due_on = severity.default_due_on(found.discovered_on, &periods)?;
            let due_on = input.due_on.unwrap_or(default_due_on);
            if due_on != default_due_on && input.due_reason.is_none() {
                return Err(Error::DueReasonRequired);
            }
            // A connector task closes at the first complete pass after the run it was opened from,
            // and names the first failure its default due date counts from.
            let opened_from =
                (input.source_kind == SourceKind::ConnectorCheck).then_some(&input.source_id);
            let id = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "INSERT INTO remediation_tasks
                     (workspace_id, source_kind, source_id, failure_check_id, owner_member_id, opened_by,
                      assigned_by, severity, default_due_on, due_on, due_reason, first_failure_check_id,
                      opened_automatically)
                 SELECT $1, $2, $3, $4, $5, $6, $6, $7, $8, $9, $10, $11, $12 WHERE NOT {} RETURNING id",
                date_overdue("$9::date")
            )))
            .bind(workspace)
            .bind(input.source_kind)
            .bind(&found.subject)
            .bind(opened_from)
            .bind(&input.owner_member_id)
            .bind(actor)
            .bind(severity)
            .bind(default_due_on)
            .bind(due_on)
            .bind(input.due_reason.as_deref())
            .bind(found.first_failure.as_deref())
            .bind(input.automatic)
            .fetch_optional(&mut **tx)
            .await
            .map_err(|error| match &error {
                // A finding that already has its one item, closed, is not eligible for another.
                sqlx::Error::Database(database)
                    if matches!(
                        database.constraint(),
                        Some(ONE_TASK_PER_VENDOR_FINDING | ONE_TASK_PER_CONTROL_REVIEW)
                    ) =>
                {
                    Error::NotEligible
                }
                _ => Error::InputStorage(error),
            })?
            .ok_or(Error::InvalidDueDate)?;
            if input.source_kind == SourceKind::VendorFinding {
                sqlx::query(
                    "UPDATE vendor_findings SET remediation_task_id = $3
                     WHERE workspace_id = $1 AND id = $2::bigint AND remediation_task_id IS NULL",
                )
                .bind(workspace)
                .bind(&found.subject)
                .bind(id)
                .execute(&mut **tx)
                .await?;
            }
            let terms = OpeningTerms {
                severity,
                default_due_on,
                due_on,
                due_reason: input.due_reason.as_deref(),
            };
            assigned(
                tx,
                workspace,
                id,
                actor,
                &input.owner_member_id,
                Some(terms),
            )
            .await?;
            id
        }
        Some((_, severity, _, _, _, _))
            if match severity {
                Some(saved) => input.severity.is_some_and(|requested| requested != saved),
                None => input.severity.is_some(),
            } =>
        {
            return Err(Error::SeverityFixed);
        }
        Some((_, _, due_on, due_reason, _, _))
            if input.due_on.is_some_and(|due| due_on != Some(due))
                || input
                    .due_reason
                    .as_ref()
                    .is_some_and(|reason| due_reason.as_ref() != Some(reason)) =>
        {
            return Err(Error::DueDateFixed);
        }
        Some((id, _, _, _, owner, fixed)) => {
            if owner.as_deref() != Some(input.owner_member_id.as_str()) {
                // The assignee's recorded fix waits for verification; a new owner would take
                // over the check it names with no work left to do.
                if fixed {
                    return Err(Error::FixRecorded);
                }
                sqlx::query(
                    "UPDATE remediation_tasks SET owner_member_id = $3, assigned_by = $4,
                         assigned_at = statement_timestamp()
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(workspace)
                .bind(id)
                .bind(&input.owner_member_id)
                .bind(actor)
                .execute(&mut **tx)
                .await
                .map_err(Error::InputStorage)?;
                assigned(tx, workspace, id, actor, &input.owner_member_id, None).await?;
            } else {
                newly_assigned = false;
            }
            id
        }
    };
    sqlx::query(
        "INSERT INTO remediation_task_requests (workspace_id, task_id, actor_member_id, owner_member_id, request_id)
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
    if newly_assigned {
        // The job opens the task in its owner's name, so nobody is left out as the one who acted.
        let actor = (!input.automatic).then_some(actor);
        tell_owner(tx, workspace, id, actor, &input.owner_member_id).await?;
    }
    task(tx, workspace, id).await
}

/// Tells the member who got the task, unless they took it themselves.
pub(crate) async fn tell_owner(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    actor: Option<&str>,
    owner: &str,
) -> Result<(), Error> {
    let task = task(tx, workspace, id).await?;
    notices::assigned(
        tx,
        Change {
            workspace,
            actor,
            kind: "remediation_task",
            id: &task.id,
            title: &task.title,
            link: &format!("/my-work?peek=remediation_task%3A{id}"),
        },
        owner,
    )
    .await?;
    Ok(())
}

async fn assigned(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    actor: &str,
    owner: &str,
    opening: Option<OpeningTerms<'_>>,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO remediation_task_history
             (workspace_id, task_id, kind, actor_member_id, owner_member_id, severity, default_due_on, due_on,
              due_reason)
         VALUES ($1, $2, 'assigned', $3, $4, $5, $6, $7, $8)",
    )
    .bind(workspace)
    .bind(id)
    .bind(actor)
    .bind(owner)
    .bind(opening.as_ref().map(|terms| terms.severity))
    .bind(opening.as_ref().map(|terms| terms.default_due_on))
    .bind(opening.as_ref().map(|terms| terms.due_on))
    .bind(opening.as_ref().and_then(|terms| terms.due_reason))
    .execute(&mut **tx)
    .await
    .map_err(Error::InputStorage)?;
    Ok(())
}
