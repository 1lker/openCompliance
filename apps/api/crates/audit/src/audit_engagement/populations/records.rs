//! Populations built from records the product keeps itself: the people on a policy
//! acknowledgement roster frozen for the engagement, check exceptions proposed in the period,
//! remediation tasks opened in the period, and the administrator accounts Google Workspace held
//! when the directory was last read in full.
//!
//! Exceptions and remediation tasks exist only in the product, so those lists are complete. A
//! roster's audience comes from the People register, which is kept by hand, so it is recorded as
//! unverified. The administrator list is a list at one moment, and its rule says which.

use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde_json::{Value, json};
use sqlx::{PgConnection, types::Json};

use super::{Built, GapState, NewRow, PopulationCompleteness, PopulationGap, PopulationKind};
use crate::{AppError, errors};

/// The source key of the one Google Workspace directory a workspace connects.
const GOOGLE_WORKSPACE: &str = "google_workspace";

fn label(text: &str) -> String {
    let text: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        "Unnamed".to_owned()
    } else {
        text.chars().take(300).collect()
    }
}

/// The frozen acknowledgement rosters of the engagement, as `(roster ID, label)`.
pub(super) async fn roster_sources(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
) -> Result<Vec<(String, String)>, AppError> {
    let rosters = sqlx::query_as::<_, (i64, String, i32, NaiveDate)>(
        "SELECT id, policy_title, revision, as_of_on FROM audit_engagement_policy_rosters
         WHERE workspace_id = $1 AND engagement_id = $2
         ORDER BY policy_title, revision, as_of_on, id",
    )
    .bind(workspace)
    .bind(engagement)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(rosters
        .into_iter()
        .map(|(id, title, revision, as_of)| (id.to_string(), roster_label(&title, revision, as_of)))
        .collect())
}

fn roster_label(title: &str, revision: i32, as_of: NaiveDate) -> String {
    let title: String = title.chars().take(240).collect();
    format!(
        "{title}, version {revision}, as of {}",
        as_of.format("%-d %b %Y")
    )
}

/// When Google Workspace last listed its administrators in full, if it did so at or after
/// `from`: a list read before the period started says nothing about the period.
pub(super) async fn administrators_read_at(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, AppError> {
    sqlx::query_scalar::<_, DateTime<Utc>>(
        "SELECT discovered_at FROM google_roster_state
         WHERE workspace_id = $1 AND discovered_at >= $2",
    )
    .bind(workspace)
    .bind(from)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The population of `kind`, or `None` when its source is not available to this engagement.
pub(super) async fn build(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    kind: PopulationKind,
    source_id: Option<i64>,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Option<Built>, AppError> {
    match (kind, source_id) {
        (PopulationKind::PolicyAcknowledgements, Some(roster)) => {
            policy_roster(connection, workspace, engagement, roster, until).await
        }
        (PopulationKind::CheckExceptions, None) => exceptions(connection, workspace, from, until)
            .await
            .map(Some),
        (PopulationKind::RemediationTasks, None) => {
            remediation_tasks(connection, workspace, from, until)
                .await
                .map(Some)
        }
        (PopulationKind::AdministratorAccounts, None) => {
            administrators(connection, workspace, from, until).await
        }
        _ => Ok(None),
    }
}

async fn policy_roster(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: &str,
    roster: i64,
    until: DateTime<Utc>,
) -> Result<Option<Built>, AppError> {
    let Some((title, revision, as_of, Json(people))) =
        sqlx::query_as::<_, (String, i32, NaiveDate, Json<Vec<Value>>)>(
            "SELECT policy_title, revision, as_of_on, rows FROM audit_engagement_policy_rosters
             WHERE workspace_id = $1 AND engagement_id = $2 AND id = $3",
        )
        .bind(workspace)
        .bind(engagement)
        .bind(roster)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
    else {
        return Ok(None);
    };
    let mut rows = Vec::with_capacity(people.len());
    for person in &people {
        let (Some(id), Some(added_at)) = (
            person.get("personId").and_then(Value::as_str),
            person
                .get("addedAt")
                .and_then(Value::as_str)
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok()),
        ) else {
            tracing::error!(
                roster,
                "A frozen acknowledgement roster row could not be read"
            );
            return Err(errors::database_unavailable(sqlx::Error::RowNotFound));
        };
        rows.push(NewRow {
            item_key: format!("person:{id}"),
            label: label(
                person
                    .get("displayName")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ),
            occurred_at: added_at.with_timezone(&Utc),
            facts: json!({
                "personId": id,
                "state": person.get("state"),
                "acknowledgedAt": person.get("acknowledgedAt"),
                "dueOn": person.get("dueOn"),
                "group": person.get("sourceGroupName"),
            }),
        });
    }
    rows.sort_by(|left, right| {
        (left.occurred_at, &left.item_key).cmp(&(right.occurred_at, &right.item_key))
    });
    Ok(Some(Built {
        until,
        source_key: format!("policy_roster:{roster}"),
        source_label: roster_label(&title, revision, as_of),
        rule: format!(
            "Every person on the acknowledgement roster of this policy version as it stood on {}, frozen when the roster was added to the engagement.",
            as_of.format("%-d %b %Y")
        ),
        rows,
        completeness: PopulationCompleteness::Unverified,
        gaps: Vec::new(),
    }))
}

async fn exceptions(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Built, AppError> {
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            DateTime<Utc>,
            DateTime<Utc>,
            Option<String>,
            Option<DateTime<Utc>>,
        ),
    >(
        "SELECT p.id, p.check_id, p.proposed_at, p.expires_at, d.decision::text, d.decided_at
         FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d
           ON (d.workspace_id, d.check_id, d.exception_id) = (p.workspace_id, p.check_id, p.id)
         WHERE p.workspace_id = $1 AND p.proposed_at >= $2 AND p.proposed_at < $3
         ORDER BY p.proposed_at, p.id",
    )
    .bind(workspace)
    .bind(from)
    .bind(until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(
        |(id, check, proposed_at, expires_at, decision, decided_at)| NewRow {
            item_key: format!("exception:{id}"),
            label: label(&format!("Exception {id} on check {check}")),
            occurred_at: proposed_at,
            facts: json!({
                "exceptionId": id.to_string(),
                "checkId": check,
                "expiresAt": expires_at.to_rfc3339_opts(SecondsFormat::Secs, true),
                "decision": decision.unwrap_or_else(|| "pending".to_owned()),
                "decidedAt": decided_at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
            }),
        },
    )
    .collect();
    Ok(Built {
        until,
        source_key: "check_exceptions".to_owned(),
        source_label: "Check exceptions".to_owned(),
        rule: "Every exception to a check proposed in the period, with the decision recorded when the population was generated.".to_owned(),
        rows,
        completeness: PopulationCompleteness::Complete,
        gaps: Vec::new(),
    })
}

async fn remediation_tasks(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Built, AppError> {
    let rows = sqlx::query_as::<
        _,
        (
            i64,
            String,
            DateTime<Utc>,
            Option<NaiveDate>,
            Option<DateTime<Utc>>,
        ),
    >(
        "SELECT id, source_kind, opened_at, due_on, verified_at
         FROM remediation_tasks
         WHERE workspace_id = $1 AND opened_at >= $2 AND opened_at < $3
         ORDER BY opened_at, id",
    )
    .bind(workspace)
    .bind(from)
    .bind(until)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(id, source, opened_at, due_on, verified_at)| NewRow {
        item_key: format!("remediation_task:{id}"),
        label: label(&format!(
            "Remediation task {id} ({})",
            source.replace('_', " ")
        )),
        occurred_at: opened_at,
        facts: json!({
            "taskId": id.to_string(),
            "source": source,
            "dueOn": due_on,
            "verifiedAt": verified_at.map(|at| at.to_rfc3339_opts(SecondsFormat::Secs, true)),
        }),
    })
    .collect();
    Ok(Built {
        until,
        source_key: "remediation_tasks".to_owned(),
        source_label: "Remediation tasks".to_owned(),
        rule: "Every remediation task opened in the period, with its state when the population was generated.".to_owned(),
        rows,
        completeness: PopulationCompleteness::Complete,
        gaps: Vec::new(),
    })
}

async fn administrators(
    connection: &mut PgConnection,
    workspace: &str,
    from: DateTime<Utc>,
    until: DateTime<Utc>,
) -> Result<Option<Built>, AppError> {
    let Some(read_at) = administrators_read_at(connection, workspace, from).await? else {
        return Ok(None);
    };
    let mut rows: Vec<NewRow> = sqlx::query_as::<_, (String, bool, bool, bool, Option<String>)>(
        "SELECT found.admin->>'userId',
                COALESCE((found.admin->>'superAdmin')::boolean, false),
                COALESCE((found.admin->>'delegated')::boolean, false),
                COALESCE((found.admin->>'viaGroup')::boolean, false),
                COALESCE(account.full_name, account.primary_email)
         FROM google_roster_state state
         CROSS JOIN LATERAL jsonb_array_elements(state.administrators) AS found (admin)
         LEFT JOIN google_admin_accounts account
           ON (account.workspace_id, account.user_id) = (state.workspace_id, found.admin->>'userId')
         WHERE state.workspace_id = $1 AND found.admin->>'userId' IS NOT NULL
         ORDER BY found.admin->>'userId'",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?
    .into_iter()
    .map(|(user, super_admin, delegated, via_group, name)| NewRow {
        item_key: format!("google_user:{user}"),
        label: label(name.as_deref().unwrap_or(&user)),
        occurred_at: read_at,
        facts: json!({
            "userId": user,
            "superAdmin": super_admin,
            "delegated": delegated,
            "viaGroup": via_group,
        }),
    })
    .collect();
    rows.dedup_by(|left, right| left.item_key == right.item_key);
    let read = read_at.to_rfc3339_opts(SecondsFormat::Secs, true);
    // The list is one moment: the population ends there when that moment is in the period.
    let until = until.min(read_at.max(from + chrono::Duration::seconds(1)));
    Ok(Some(Built {
        until,
        source_key: GOOGLE_WORKSPACE.to_owned(),
        source_label: "Google Workspace".to_owned(),
        rule: format!(
            "Every account that held an administrator role in Google Workspace when the directory was last read in full, at {read}. The list is that one moment: an account that held a role earlier in the period and lost it before then is not listed, and one that gained a role after the period ended is."
        ),
        rows,
        // One read never shows who held a role through the period, so the list is never complete.
        completeness: PopulationCompleteness::Incomplete,
        gaps: vec![PopulationGap {
            from,
            until,
            state: GapState::NotCollected,
            reason: None,
        }],
    }))
}
