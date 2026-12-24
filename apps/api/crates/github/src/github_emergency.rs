//! Emergency changes: a pull request merged without an independent approval, marked with the
//! operator's label, and approved afterwards in Open Compliance within the operator's days.
//!
//! [`EmergencyRule::apply`] puts the settings and the recorded approval into a capture before it
//! is judged, so the stored evidence holds everything the result rests on.

use std::num::NonZeroU64;

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    access::Member,
    connector_contract::github::{
        EMERGENCY_LABEL, EMERGENCY_PARAMETERS, RETROSPECTIVE_APPROVAL_DAYS,
    },
    github_approval::{
        ApprovalSnapshot, EmergencyReview, EmergencyState, Outcome, RetrospectiveApproval,
        emergency_state,
    },
    github_transport::GitHubAccount,
    people::{PersonRef, person_sql},
    test_settings,
};

/// Open emergency changes one job reads again for one repository, those judged longest ago first.
/// The rest wait for the next job.
const REJUDGED_PER_JOB: i64 = 25;
/// Recorded approvals the connection page lists, newest first.
const LISTED_APPROVALS: i64 = 50;

/// The operator's emergency change settings and the database clock, read once per write.
pub(crate) struct EmergencyRule {
    label: Option<String>,
    approval_days: Option<u16>,
    now: DateTime<Utc>,
}

impl EmergencyRule {
    pub(crate) async fn load(
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<Self, sqlx::Error> {
        let settings =
            test_settings::resolve(&mut *connection, workspace, &EMERGENCY_PARAMETERS).await?;
        let now = sqlx::query_scalar("SELECT statement_timestamp()")
            .fetch_one(connection)
            .await?;
        Ok(Self {
            label: settings
                .label(EMERGENCY_LABEL.key)
                .filter(|label| !label.trim().is_empty()),
            approval_days: settings.days(RETROSPECTIVE_APPROVAL_DAYS.key),
            now,
        })
    }

    /// Puts what the emergency change rule judges by into the snapshot.
    pub(crate) async fn apply(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
        repository_id: Option<NonZeroU64>,
        number: NonZeroU64,
        snapshot: &mut ApprovalSnapshot,
    ) -> Result<(), sqlx::Error> {
        if self.label.is_none() {
            snapshot.labels = None;
        }
        let mut emergency = EmergencyReview {
            label: self.label.clone(),
            approval_days: self.approval_days,
            ..EmergencyReview::default()
        };
        snapshot.emergency = Some(emergency.clone());
        // Only a change that still waits needs the approval and the clock. Every other record
        // stays the same whenever it is captured again.
        if emergency_state(snapshot) != Some(EmergencyState::Awaiting) {
            return Ok(());
        }
        if let Some(repository_id) = repository_id {
            emergency.approval = approval(connection, workspace, repository_id, number).await?;
        }
        emergency.past_deadline = snapshot
            .merged_at
            .and_then(|merged_at| emergency.deadline(merged_at))
            .is_some_and(|deadline| self.now > deadline);
        snapshot.emergency = Some(emergency);
        Ok(())
    }
}

async fn approval(
    connection: &mut PgConnection,
    workspace: &str,
    repository_id: NonZeroU64,
    number: NonZeroU64,
) -> Result<Option<RetrospectiveApproval>, sqlx::Error> {
    let row: Option<(String, String, DateTime<Utc>, String, String)> = sqlx::query_as(
        "SELECT approver_github_id::text, approver_github_login, approved_at, reason,
                approver_member_id
         FROM github_retrospective_approvals
         WHERE workspace_id = $1 AND repository_id = $2::text::numeric
           AND pull_request = $3::text::numeric",
    )
    .bind(workspace)
    .bind(repository_id.to_string())
    .bind(number.to_string())
    .fetch_optional(connection)
    .await?;
    row.map(
        |(id, approver_login, approved_at, reason, recorded_by_member_id)| {
            Ok(RetrospectiveApproval {
                approver_id: stored_number(&id)?,
                approver_login,
                approved_at,
                reason,
                recorded_by_member_id,
            })
        },
    )
    .transpose()
}

fn stored_number(value: &str) -> Result<NonZeroU64, sqlx::Error> {
    value
        .parse()
        .map_err(|error: std::num::ParseIntError| sqlx::Error::Decode(error.into()))
}

/// Keeps a judged pull request on the list later jobs read again, or takes it off once settled. An
/// undecided result, such as an incomplete read or a label setting that was cleared, settles
/// nothing.
#[allow(clippy::too_many_arguments)] // one row's columns and what decides whether it stays
pub(crate) async fn track(
    connection: &mut PgConnection,
    workspace: &str,
    repository_id: NonZeroU64,
    number: NonZeroU64,
    check_id: &str,
    merged_at: Option<DateTime<Utc>>,
    state: Option<EmergencyState>,
    outcome: Outcome,
) -> Result<(), sqlx::Error> {
    let open = merged_at.filter(|_| state.is_some_and(EmergencyState::is_open));
    if let Some(merged_at) = open {
        sqlx::query(
            "INSERT INTO github_open_emergency_changes
                 (workspace_id, repository_id, pull_request, check_id, merged_at)
             VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5)
             ON CONFLICT (workspace_id, repository_id, pull_request) DO UPDATE
             SET check_id = EXCLUDED.check_id, merged_at = EXCLUDED.merged_at,
                 judged_at = statement_timestamp()",
        )
        .bind(workspace)
        .bind(repository_id.to_string())
        .bind(number.to_string())
        .bind(check_id)
        .bind(merged_at)
        .execute(connection)
        .await?;
    } else if outcome != Outcome::InsufficientEvidence {
        sqlx::query(
            "DELETE FROM github_open_emergency_changes
             WHERE workspace_id = $1 AND repository_id = $2::text::numeric
               AND pull_request = $3::text::numeric",
        )
        .bind(workspace)
        .bind(repository_id.to_string())
        .bind(number.to_string())
        .execute(connection)
        .await?;
    }
    Ok(())
}

/// Puts the changes a job tried to read at the end of the list, also those it could not read or
/// that settled nothing, so none of them keeps the others from being read.
pub(crate) async fn tried(
    connection: &mut PgConnection,
    workspace: &str,
    repository_id: NonZeroU64,
    numbers: &[NonZeroU64],
) -> Result<(), sqlx::Error> {
    let numbers: Vec<String> = numbers.iter().map(ToString::to_string).collect();
    sqlx::query(
        "UPDATE github_open_emergency_changes SET judged_at = statement_timestamp()
         WHERE workspace_id = $1 AND repository_id = $2::text::numeric
           AND pull_request = ANY($3::text[]::numeric[])",
    )
    .bind(workspace)
    .bind(repository_id.to_string())
    .bind(numbers)
    .execute(connection)
    .await?;
    Ok(())
}

/// The open emergency changes of a repository a job reads again.
pub(crate) async fn open_changes(
    connection: &mut PgConnection,
    workspace: &str,
    repository_id: NonZeroU64,
) -> Result<Vec<NonZeroU64>, sqlx::Error> {
    sqlx::query_scalar::<_, String>(
        "SELECT pull_request::text FROM github_open_emergency_changes
         WHERE workspace_id = $1 AND repository_id = $2::text::numeric
         ORDER BY judged_at, pull_request LIMIT $3",
    )
    .bind(workspace)
    .bind(repository_id.to_string())
    .bind(REJUDGED_PER_JOB)
    .fetch_all(connection)
    .await?
    .iter()
    .map(|number| stored_number(number))
    .collect()
}

/// Records an approval at the server's time, in place of an earlier one.
pub(crate) async fn record_approval(
    connection: &mut PgConnection,
    member: &Member,
    repository_id: NonZeroU64,
    number: NonZeroU64,
    approver: &GitHubAccount,
    reason: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO github_retrospective_approvals
             (workspace_id, repository_id, pull_request, approver_member_id, approver_github_id,
              approver_github_login, reason)
         VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5::text::numeric, $6, $7)
         ON CONFLICT (workspace_id, repository_id, pull_request) DO UPDATE
         SET approver_member_id = EXCLUDED.approver_member_id,
             approver_github_id = EXCLUDED.approver_github_id,
             approver_github_login = EXCLUDED.approver_github_login,
             reason = EXCLUDED.reason, approved_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(repository_id.to_string())
    .bind(number.to_string())
    .bind(&member.member_id)
    .bind(approver.id.to_string())
    .bind(&approver.login)
    .bind(reason)
    .execute(connection)
    .await?;
    Ok(())
}

/// An emergency change whose result still waits.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubOpenEmergencyChange)]
pub struct OpenChange {
    repository_id: String,
    /// The repository's current name; absent once the installation no longer lists it.
    #[schema(required = true)]
    repository: Option<String>,
    pull_request: String,
    check_id: String,
    merged_at: DateTime<Utc>,
    /// The last moment an approval counts; absent while the approval window is not set.
    #[sqlx(skip)]
    #[schema(required = true)]
    deadline: Option<DateTime<Utc>>,
}

/// An approval recorded after an emergency merge.
#[derive(Serialize, sqlx::FromRow, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubRetrospectiveApproval)]
pub struct RecordedApproval {
    repository_id: String,
    #[schema(required = true)]
    repository: Option<String>,
    pull_request: String,
    approver_login: String,
    #[sqlx(json)]
    recorded_by: PersonRef,
    approved_at: DateTime<Utc>,
    reason: String,
}

/// The connection's emergency changes: those that wait, and the approvals recorded.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = GitHubEmergencyChanges)]
pub struct EmergencyChanges {
    open: Vec<OpenChange>,
    approvals: Vec<RecordedApproval>,
}

const REPOSITORY_NAME: &str = "(SELECT known.full_name FROM github_repositories known
     WHERE (known.workspace_id, known.repository_id) = (item.workspace_id, item.repository_id)
     ORDER BY known.observed_at DESC NULLS LAST, known.installation_id DESC LIMIT 1)";

pub(crate) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<EmergencyChanges, sqlx::Error> {
    let rule = EmergencyRule::load(&mut *connection, workspace).await?;
    let mut open: Vec<OpenChange> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT item.repository_id::text, {REPOSITORY_NAME} AS repository,
                item.pull_request::text, item.check_id, item.merged_at
         FROM github_open_emergency_changes item
         WHERE item.workspace_id = $1
           -- A repository that is no longer selected is not read, and cannot be approved for.
           AND EXISTS (SELECT 1 FROM github_repositories repository
                       WHERE (repository.workspace_id, repository.repository_id)
                             = (item.workspace_id, item.repository_id)
                         AND repository.decision = 'selected')
         ORDER BY item.merged_at, item.repository_id, item.pull_request"
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    let review = EmergencyReview {
        approval_days: rule.approval_days,
        ..EmergencyReview::default()
    };
    for change in &mut open {
        change.deadline = review.deadline(change.merged_at);
    }
    let approvals = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT item.repository_id::text, {REPOSITORY_NAME} AS repository,
                item.pull_request::text, item.approver_github_login AS approver_login,
                {} AS recorded_by, item.approved_at, item.reason
         FROM github_retrospective_approvals item
         WHERE item.workspace_id = $1
         ORDER BY item.approved_at DESC, item.repository_id, item.pull_request LIMIT $2",
        person_sql!("item.workspace_id", "item.approver_member_id")
    )))
    .bind(workspace)
    .bind(LISTED_APPROVALS)
    .fetch_all(connection)
    .await?;
    Ok(EmergencyChanges { open, approvals })
}
