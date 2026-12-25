//! Approved exceptions near their last day: which ones, and who is told before they end.

use std::time::Duration;

use chrono::NaiveDate;
use serde_json::{Map, json};
use sqlx::PgPool;

use super::{link, renewed_sql, state_sql};
use crate::{
    capabilities::Capability,
    control_register::{TODAY_UTC, member_admitted},
    limits::TITLE_MAX,
    notification_events::{
        self, NewNotificationEvent, NotificationEventKind, NotificationTarget,
        POLICY_EXCEPTION_TARGET, RecipientScope,
    },
    route_guard::MANAGE_PROGRAM,
};

/// How many days before its last day an exception counts as ending: time to renew it or to follow the policy
/// again.
const ENDING_WITHIN_DAYS: i32 = 30;

/// How often ending exceptions are looked for.
const SWEEP_INTERVAL: Duration = Duration::from_secs(600);

/// SQL: whether the exception `{exception}` with its decision `{decision}` is in force, soon ends and has no
/// renewal. A short exception counts as ending in the second half of its time, not from its first day. One whose
/// person has left never does: it cannot be renewed, and nobody is left who has to follow the policy again.
pub fn ending_sql(exception: &str, decision: &str) -> String {
    format!(
        "({state} = 'approved' AND NOT {renewed}
          AND {exception}.expires_on - {TODAY_UTC} <= LEAST({ENDING_WITHIN_DAYS},
              ({exception}.expires_on - ({exception}.proposed_at AT TIME ZONE 'UTC')::date) / 2)
          AND NOT EXISTS (SELECT 1 FROM policy_directory_people gone
              WHERE (gone.workspace_id, gone.id) = ({exception}.workspace_id, {exception}.person_id)
                AND NOT gone.active))",
        state = state_sql(exception, decision),
        renewed = renewed_sql(exception),
    )
}

/// SQL: whether the owner of `policy`, a row of `program_policies`, manages the program. Everybody who does
/// looks after a policy whose owner does not. `$1` is the workspace ID.
pub fn owner_manages_sql() -> String {
    member_admitted(MANAGE_PROGRAM).replace("owner_member_id", "policy.owner_member_id")
}

/// Tells whoever looks after a policy about its exceptions that soon end, every ten minutes.
pub async fn run_sweep(pool: PgPool) {
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = sweep(&pool, None).await {
            tracing::warn!(%error, "Ending policy exceptions could not be announced");
        }
    }
}

/// One pass of [`run_sweep`], in one workspace when it is given. Each exception is announced once.
pub async fn sweep(pool: &PgPool, workspace: Option<&str>) -> Result<(), sqlx::Error> {
    let mut connection = pool.acquire().await?;
    let ending: Vec<(String, i64, i64, String, NaiveDate, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT exception.workspace_id, exception.policy_id, exception.id, head.title, exception.expires_on,
                    CASE WHEN {owner_manages} THEN policy.owner_member_id END
             FROM policy_exceptions exception
             JOIN policy_exception_decisions decision
               ON (decision.workspace_id, decision.exception_id) = (exception.workspace_id, exception.id)
             JOIN program_policies policy
               ON (policy.workspace_id, policy.id) = (exception.workspace_id, exception.policy_id)
             JOIN LATERAL (
                 SELECT title FROM program_policy_revisions
                 WHERE (workspace_id, policy_id) = (policy.workspace_id, policy.id)
                 ORDER BY revision DESC LIMIT 1
             ) head ON TRUE
             WHERE ($1::text IS NULL OR exception.workspace_id = $1)
               AND policy.retired_at IS NULL AND {ending}
             ORDER BY exception.workspace_id, exception.id",
            owner_manages = owner_manages_sql().replace("$1", "policy.workspace_id"),
            ending = ending_sql("exception", "decision"),
        )))
        .bind(workspace)
        .fetch_all(&mut *connection)
        .await?;
    for (workspace, policy, id, title, expires_on, owner) in ending {
        let kind = NotificationEventKind::PolicyExceptionEnding;
        let mut payload = Map::new();
        payload.insert("expiresOn".to_owned(), json!(expires_on));
        let event = NewNotificationEvent::new(
            &workspace,
            kind,
            // Told once: the emit ignores a key it already holds.
            format!("{}:{id}", kind.as_str()),
            NotificationTarget::new(
                POLICY_EXCEPTION_TARGET,
                id.to_string(),
                title.chars().take(TITLE_MAX).collect::<String>(),
                link(policy),
            ),
            match owner {
                Some(owner) => RecipientScope::members(vec![owner]),
                None => RecipientScope::capability(Capability::ProgramManagement),
            },
        )
        .with_payload(payload);
        // One exception that cannot be announced must not hold back the others.
        if let Err(error) = notification_events::emit_in_connection(&mut connection, event).await {
            tracing::warn!(%error, workspace, "An ending policy exception could not be announced");
        }
    }
    Ok(())
}
