//! A test's owner: the member who answers for its failures. A test is owned by the owner of its
//! main control (the oldest control in use whose current revision names the test) until an
//! operator chooses another owner on the test's page; choosing no one returns it to the main
//! control's owner. A test without a main control and without a chosen owner has no owner.

use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::{LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION},
    errors,
    people::{self, NamesPeople, PersonRef, person_json},
    remediation_tasks::REMEDIATION_OWNERS,
    test_catalog::{self, CatalogRule},
    valid_id,
};

/// The OpenAPI tag the published contract groups these routes under.
const OPENAPI_TAG: &str = "test_catalog::routes";

/// Where a test's owner comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = TestOwnerSource)]
pub enum OwnerSource {
    /// An operator chose this owner on the test's page.
    Chosen,
    /// The owner of the test's main control.
    Control,
}

/// The control whose owner owns a test.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestOwnerControl)]
pub struct OwnerControl {
    control_id: String,
    title: String,
}

/// A test's owner and where the owner comes from.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestOwner)]
pub struct TestOwner {
    person: PersonRef,
    source: OwnerSource,
    /// The test's main control, when it has one; its owner owns the test unless another was chosen.
    #[schema(required = true)]
    control: Option<OwnerControl>,
    /// Who chose the owner, and when; none while the main control's owner owns the test.
    #[schema(required = true)]
    chosen_by: Option<PersonRef>,
    #[schema(required = true)]
    chosen_at: Option<DateTime<Utc>>,
    /// The main control's owner, who gets the test's tasks when the chosen owner cannot: a member
    /// who left, or whose role may no longer own remediation.
    #[serde(skip)]
    control_owner: Option<String>,
}

impl NamesPeople for TestOwner {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        let mut people = vec![&mut self.person];
        people.extend(self.chosen_by.iter_mut());
        people
    }
}

#[derive(sqlx::FromRow)]
struct ChosenRow {
    rule_id: String,
    person: DbJson<PersonRef>,
    chosen_by: DbJson<PersonRef>,
    chosen_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
struct ControlRow {
    control_id: String,
    title: String,
    rule_version: String,
    person: DbJson<PersonRef>,
}

/// The owner of each of `rules` in `workspace` that has one, by rule ID.
pub async fn owners(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &'static [CatalogRule],
) -> Result<HashMap<&'static str, TestOwner>, sqlx::Error> {
    let versions: Vec<&str> = rules
        .iter()
        .flat_map(|rule| rule.versions.iter().map(|known| known.version))
        .collect();
    let controls: Vec<ControlRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS control_id, snapshot.definition->>'title' AS title,
                snapshot.definition->>'automatedRule' AS rule_version,
                {} AS person
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
         ) snapshot
         WHERE c.workspace_id = $1 AND snapshot.definition->>'automatedRule' = ANY($2)
           AND c.retired_at IS NULL
         ORDER BY c.id",
        person_json(
            "c.workspace_id",
            "CASE WHEN latest.revision IS NULL THEN c.owner_member_id
                  ELSE latest.definition->>'ownerMemberId' END"
        )
    )))
    .bind(workspace)
    .bind(&versions)
    .fetch_all(&mut *connection)
    .await?;
    let chosen: Vec<ChosenRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT rule_id, {} AS person, {} AS chosen_by, set_at AS chosen_at
         FROM test_owners WHERE workspace_id = $1",
        person_json("$1", "owner_member_id"),
        person_json("$1", "set_by_member_id"),
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;

    let mut owners = HashMap::new();
    for rule in rules {
        let main = controls
            .iter()
            .find(|row| rule.knows_version(&row.rule_version));
        let control = main.map(|row| OwnerControl {
            control_id: row.control_id.clone(),
            title: row.title.clone(),
        });
        let owner = if let Some(row) = chosen.iter().find(|row| row.rule_id == rule.rule.id) {
            Some(TestOwner {
                person: row.person.0.clone(),
                source: OwnerSource::Chosen,
                control,
                chosen_by: Some(row.chosen_by.0.clone()),
                chosen_at: Some(row.chosen_at),
                control_owner: main.map(|row| row.person.0.id.clone()),
            })
        } else {
            main.map(|row| TestOwner {
                person: row.person.0.clone(),
                source: OwnerSource::Control,
                control,
                chosen_by: None,
                chosen_at: None,
                control_owner: None,
            })
        };
        if let Some(owner) = owner {
            owners.insert(rule.rule.id, owner);
        }
    }
    Ok(owners)
}

#[derive(sqlx::FromRow)]
struct CustomRow {
    rule_id: String,
    chosen: Option<DbJson<PersonRef>>,
    chosen_by: Option<DbJson<PersonRef>>,
    chosen_at: Option<DateTime<Utc>>,
    control_id: Option<String>,
    title: Option<String>,
    control_owner: Option<DbJson<PersonRef>>,
}

/// The owner of each custom test in use on connected data that has one, by rule ID: the member
/// chosen for it, or the owner of the oldest control in use it checks.
pub(crate) async fn custom_test_owners(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashMap<String, TestOwner>, sqlx::Error> {
    let rows: Vec<CustomRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT rule.id AS rule_id,
                CASE WHEN owner.rule_id IS NOT NULL THEN {chosen} END AS chosen,
                CASE WHEN owner.rule_id IS NOT NULL THEN {chosen_by} END AS chosen_by,
                owner.set_at AS chosen_at, main.control_id, main.title,
                CASE WHEN main.control_id IS NOT NULL THEN {control_owner} END AS control_owner
         FROM custom_rules rule
         LEFT JOIN test_owners owner
           ON (owner.workspace_id, owner.rule_id) = (rule.workspace_id, rule.id)
         LEFT JOIN LATERAL (
             SELECT c.id::text AS control_id,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title,
                    CASE WHEN latest.revision IS NULL THEN c.owner_member_id
                         ELSE latest.definition->>'ownerMemberId' END AS owner_member_id
             FROM program_controls c
             {LATEST_CONTROL_REVISION}
             WHERE c.workspace_id = rule.workspace_id AND c.id = ANY(rule.control_ids)
               AND c.retired_at IS NULL
             ORDER BY c.id LIMIT 1
         ) main ON TRUE
         WHERE rule.workspace_id = $1 AND rule.conditions IS NOT NULL AND rule.retired_at IS NULL",
        chosen = person_json("$1", "owner.owner_member_id"),
        chosen_by = person_json("$1", "owner.set_by_member_id"),
        control_owner = person_json("$1", "main.owner_member_id"),
    )))
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let source = if row.chosen.is_some() {
                OwnerSource::Chosen
            } else {
                OwnerSource::Control
            };
            let control_owner = row
                .control_owner
                .as_ref()
                .map(|owner| owner.0.id.clone())
                .filter(|_| row.chosen.is_some());
            let owner = TestOwner {
                person: row.chosen.or(row.control_owner)?.0,
                source,
                control: row
                    .control_id
                    .zip(row.title)
                    .map(|(control_id, title)| OwnerControl { control_id, title }),
                chosen_by: row.chosen_by.map(|by| by.0),
                chosen_at: row.chosen_at,
                control_owner,
            };
            Some((row.rule_id, owner))
        })
        .collect())
}

/// Request body for `PUT /api/test-catalog/{ruleId}/owner`.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ChangeTestOwner)]
pub struct ChangeOwner {
    /// A member who may own remediation work; null returns the test to its main control's owner.
    #[serde(default, deserialize_with = "present")]
    #[schema(required = true, value_type = Option<String>)]
    owner_member_id: Option<Option<String>>,
    /// The test's owner when it was read, whether chosen or its main control's, empty for none. When
    /// it is somebody else by now, nothing changes and the answer is 409 `revision_changed`. Without
    /// it, any owner is replaced.
    expected_owner_member_id: Option<String>,
}

/// A field that must be sent, even as null: a missing field reads as `None`, null as `Some(None)`.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

/// A test's owner after a change.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = TestOwnerResponse)]
pub struct OwnerResponse {
    access: Member,
    rule_id: String,
    /// None when the test has no main control and no chosen owner.
    #[schema(required = true)]
    owner: Option<TestOwner>,
}

#[utoipa::path(
    put,
    path = "/api/test-catalog/{ruleId}/owner",
    operation_id = "changeTestOwner",
    tag = OPENAPI_TAG,
    params(("ruleId" = String, Path, description = "Rule identifier, such as github.change-approval")),
    request_body = ChangeOwner,
    responses(
        (status = 200, description = "The test's owner after the change: the chosen member, or the main control's owner when none is chosen", body = OwnerResponse),
        (status = 400, description = "Invalid owner", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "No such test, or the owner may not own remediation work in this workspace", body = ApiError),
        (status = 409, description = "The test has another owner than the expected one", body = ApiError),
        (status = 500, description = "The owner could not be changed", body = ApiError)
    )
)]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, axum::extract::rejection::PathRejection>,
    payload: Result<Json<ChangeOwner>, JsonRejection>,
) -> Result<Json<OwnerResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(rule_id) = path.map_err(|_| errors::not_found())?;
    let shipped = test_catalog::find(test_catalog::SHIPPED, &rule_id);
    if shipped.is_none() {
        // A custom test on connected data, locked so its retirement waits for this change.
        sqlx::query_scalar::<_, String>(
            "SELECT id FROM custom_rules
             WHERE workspace_id = $1 AND id = $2 AND conditions IS NOT NULL
               AND retired_at IS NULL
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&rule_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
    }
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let chosen = input.owner_member_id.ok_or_else(errors::invalid)?;
    // A test without a chosen owner has no row to lock: every change of an owner, with or without an
    // expected one, waits for the one before.
    sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(&member.workspace_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
    if let Some(expected) = input.expected_owner_member_id {
        let current = current_owner(&mut tx, &member.workspace_id, shipped, &rule_id).await?;
        let current = current.as_ref().map(TestOwner::member_id);
        if current.unwrap_or_default() != expected && current != chosen.as_deref() {
            return Err(errors::conflict(ErrorCode::RevisionChanged));
        }
    }
    match chosen.as_deref() {
        Some(owner) => {
            if !valid_id(owner) {
                return Err(errors::invalid());
            }
            access::require_admitted_member(
                &mut tx,
                &member.workspace_id,
                owner,
                &REMEDIATION_OWNERS,
            )
            .await?;
            sqlx::query(
                "INSERT INTO test_owners (workspace_id, rule_id, owner_member_id, set_by_member_id)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (workspace_id, rule_id) DO UPDATE
                 SET owner_member_id = EXCLUDED.owner_member_id,
                     set_by_member_id = EXCLUDED.set_by_member_id,
                     set_at = EXCLUDED.set_at
                 WHERE test_owners.owner_member_id IS DISTINCT FROM EXCLUDED.owner_member_id",
            )
            .bind(&member.workspace_id)
            .bind(&rule_id)
            .bind(owner)
            .bind(&member.member_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
        }
        None => {
            sqlx::query("DELETE FROM test_owners WHERE workspace_id = $1 AND rule_id = $2")
                .bind(&member.workspace_id)
                .bind(&rule_id)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
        }
    }
    let mut owner = current_owner(&mut tx, &member.workspace_id, shipped, &rule_id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, owner.iter_mut());
    Ok(Json(OwnerResponse {
        access: member,
        rule_id,
        owner,
    }))
}

/// The owner of one test: a shipped one, or the custom test `rule_id`.
async fn current_owner(
    tx: &mut sqlx::PgConnection,
    workspace: &str,
    shipped: Option<&'static CatalogRule>,
    rule_id: &str,
) -> Result<Option<TestOwner>, AppError> {
    match shipped {
        Some(rule) => owners(tx, workspace, std::slice::from_ref(rule))
            .await
            .map(|mut owners| owners.remove(rule.rule.id)),
        None => custom_test_owners(tx, workspace)
            .await
            .map(|mut owners| owners.remove(rule_id)),
    }
    .map_err(errors::database_unavailable)
}

impl TestOwner {
    /// The owning member's ID.
    pub fn member_id(&self) -> &str {
        &self.person.id
    }
}

/// SQL: whether the connector record `r` is a custom test's result.
const CUSTOM_TEST: &str = "EXISTS (SELECT 1 FROM custom_rule_results custom
    WHERE (custom.workspace_id, custom.check_id) = (r.workspace_id, r.check_id))";

/// How often the job looks for failing tests without a task: a run records its result at most
/// this long before the owner's task opens.
const FAILING_TESTS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(300);

/// Opens a remediation task for the owner of each failing test, every few minutes.
pub async fn run(pool: sqlx::PgPool) {
    let mut tick = tokio::time::interval(FAILING_TESTS_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(error) = open_tasks_for_failing_tests(&pool).await {
            tracing::warn!(%error, "Remediation tasks for failing tests could not be opened");
        }
    }
}

/// Opens a remediation task for the owner of every test whose latest result on a target failed
/// and that has no open task, in every workspace; returns how many it opened or found. A test
/// without an owner gets none, and an open task keeps the owner it has. A test the workspace does
/// not follow (`test_rule_needed`) gets none. GitHub's own checks are left to its own scheduled-check
/// tasks. A later complete pass closes the task, as for any connector
/// task.
pub async fn open_tasks_for_failing_tests(pool: &sqlx::PgPool) -> Result<usize, sqlx::Error> {
    let workspaces: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT r.workspace_id FROM live_connector_heads r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE (r.provider <> 'github' OR {CUSTOM_TEST}) AND c.status = 'failed' AND c.tombstoned_at IS NULL
         ORDER BY r.workspace_id",
    )))
    .fetch_all(pool)
    .await?;
    let mut opened = 0;
    for workspace in workspaces {
        // One workspace's error must not keep the others without their tasks.
        match open_for_workspace(pool, &workspace).await {
            Ok(count) => opened += count,
            Err(error) => tracing::warn!(
                %error,
                workspace,
                "Remediation tasks for a workspace's failing tests could not be opened"
            ),
        }
    }
    Ok(opened)
}

/// [`open_tasks_for_failing_tests`] for one workspace.
pub async fn open_for_workspace(
    pool: &sqlx::PgPool,
    workspace: &str,
) -> Result<usize, sqlx::Error> {
    let mut connection = pool.acquire().await?;
    let owners = owners(&mut connection, workspace, test_catalog::SHIPPED).await?;
    let custom_owners = custom_test_owners(&mut connection, workspace).await?;
    let failing: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT latest.rule_id, latest.check_id FROM (
             SELECT DISTINCT ON (r.provider, r.rule_id, r.target_id)
                    r.provider, r.rule_id, c.id AS check_id, c.status
             FROM live_connector_heads r
             JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
             WHERE r.workspace_id = $1 AND (r.provider <> 'github' OR {CUSTOM_TEST})
               AND c.tombstoned_at IS NULL AND NOT {left}
             ORDER BY r.provider, r.rule_id, r.target_id, c.checked_at DESC, c.id DESC
             -- Keeps test_rule_needed below from running for every record instead of every failing result.
             OFFSET 0
         ) latest
         WHERE latest.status = 'failed'
           AND test_rule_needed($1, latest.provider, latest.rule_id)
           AND NOT EXISTS (
               SELECT 1 FROM remediation_tasks task
               WHERE task.workspace_id = $1 AND {names} AND {TASK_OPEN}
           )
           AND NOT EXISTS (
               SELECT 1 FROM remediation_tasks task
               WHERE task.workspace_id = $1 AND {same_subject} AND {TASK_OPEN}
                 AND NOT {earlier}
           )
         ORDER BY latest.rule_id, latest.check_id",
        left = crate::checks::left_behind(
            "r.workspace_id",
            "r.provider",
            "r.target_id",
            "c.checked_at",
        ),
        names = crate::checks::names_check("latest.check_id"),
        same_subject = crate::checks::follows_check_subject("latest.check_id"),
        TASK_OPEN = crate::checks::TASK_OPEN,
        earlier = crate::checks::on_earlier_failure("task", "latest.check_id"),
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await?;
    drop(connection);
    let mut opened = 0;
    for (rule_id, check_id) in failing {
        let Some(owner) = owners
            .get(rule_id.as_str())
            .or_else(|| custom_owners.get(&rule_id))
        else {
            continue;
        };
        for member_id in std::iter::once(owner.member_id()).chain(owner.control_owner.as_deref()) {
            if crate::remediation_tasks::store::open_for_failed_check(
                pool, workspace, member_id, &check_id,
            )
            .await?
            .is_some()
            {
                opened += 1;
                break;
            }
        }
    }
    Ok(opened)
}
