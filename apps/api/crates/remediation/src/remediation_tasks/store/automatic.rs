//! Remediation tasks opened for a test's owner when the test fails, by the job that follows
//! failing tests rather than by a person.

use open_compliance_core::workspace_periods;
use sqlx::PgPool;

use super::{
    open::open,
    types::{Error, Opening, Severity, SourceKind},
};

use crate::access::Member;

/// The severity of a task the job opens: a test does not say how severe its failure is, so the
/// owner starts from the middle and the due date that goes with it.
pub const AUTOMATIC_SEVERITY: Severity = Severity::Medium;

/// Why an automatic task is due later than its severity's default: the test was already failing
/// past that date when the job first saw it with an owner, and no task starts overdue.
const LATE_REASON: &str =
    "The test was already failing past its default due date when it got an owner.";

/// Opens the remediation task of the failed connector check `check_id` for `owner`, unless the
/// failure has one: an open task keeps its owner. Returns the task's ID, or `None` when the check
/// cannot take a task (it passed since, a later run settled it, the task was closed without
/// proof) or the owner may not own remediation work. Running it again for the same check opens
/// nothing new.
pub async fn open_for_failed_check(
    pool: &PgPool,
    workspace: &str,
    owner: &str,
    check_id: &str,
) -> Result<Option<String>, sqlx::Error> {
    for late in [false, true] {
        let mut tx = pool.begin().await?;
        let Some(member) = sqlx::query_as::<_, Member>(
            "SELECT * FROM effective_workspace_members WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(owner)
        .fetch_optional(&mut *tx)
        .await?
        else {
            return Ok(None);
        };
        let due_on = if late {
            let periods = workspace_periods::read(&mut tx, workspace).await?;
            Some(
                sqlx::query_scalar::<_, chrono::NaiveDate>(
                    "SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date + $1::int",
                )
                .bind(AUTOMATIC_SEVERITY.due_days(&periods))
                .fetch_one(&mut *tx)
                .await?,
            )
        } else {
            None
        };
        let opening = Opening {
            request_id: format!("automatic:{check_id}"),
            source_kind: SourceKind::ConnectorCheck,
            source_id: check_id.to_owned(),
            owner_member_id: owner.to_owned(),
            severity: Some(AUTOMATIC_SEVERITY),
            due_on,
            due_reason: late.then(|| LATE_REASON.to_owned()),
            expected_owner_member_id: None,
            automatic: true,
        };
        match open(&mut tx, &member, opening, None).await {
            Ok(task) => {
                tx.commit().await?;
                return Ok(Some(task.id));
            }
            Err(Error::InvalidDueDate) if !late => continue,
            Err(Error::Storage(error) | Error::InputStorage(error)) => return Err(error),
            Err(_) => return Ok(None),
        }
    }
    Ok(None)
}
