//! Custom rules: checks the product has no connector for. An operator defines a rule (its
//! identifier, what it checks, what pass and fail mean and how often a result is expected), and the
//! workspace's own script reports its results through an API token that holds the push scope for
//! that rule. A pushed result is stored as a check, held to the coverage rule every connector
//! follows: a result whose coverage is incomplete or not stated never passes. Its source is the
//! token, so it is self-reported wherever it appears. A rule with conditions is a test Open
//! Compliance judges itself on connected data ([`crate::custom_tests`]); no token reports it.

use axum::{
    Json,
    body::Bytes,
    extract::{
        Path, Query, State,
        rejection::{BytesRejection, JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Datelike, Utc};
use open_compliance_core::canonical_json::hex_lower;
use open_compliance_core::invalid_field::{
    InvalidFieldError, invalid_field, read_fields, refused_bytes,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::borrow::Cow;
use utoipa::{
    PartialSchema, ToSchema,
    openapi::{
        RefOr,
        schema::{AdditionalProperties, ObjectBuilder, OneOfBuilder, Schema, Type},
    },
};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::{CheckStatus, ResultCoverage, TASK_OPEN, source_gone},
    control_register::{PAGE_SIZE, TEXT_MAX, TITLE_MAX},
    custom_tests::conditions::Conditions,
    errors::{conflict, database_input, database_unavailable, invalid_code, not_found},
    page_cursor::{AfterQuery, after_cursor},
    people::{PersonRef, person_json},
    test_catalog::{SHIPPED, find},
    valid_id, validation,
};
use open_compliance_core::api_tokens;

/// The longest rule identifier: the bound the check record keeps for every rule.
pub const RULE_ID_MAX: usize = 128;
/// The longest subject a result names.
pub const SUBJECT_MAX: usize = TITLE_MAX;
/// The header a script sends its idempotency key in.
pub const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// A rule identifier: lowercase letters and digits in words joined by single dots or hyphens.
pub fn valid_rule_id(value: &str) -> bool {
    value.len() <= RULE_ID_MAX
        && !value.is_empty()
        && value.split(['.', '-']).all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

/// Text trimmed, present, without a NUL character and no longer than `max` characters.
pub(crate) fn bounded(value: &str, max: usize) -> Option<String> {
    validation::text(value, max).ok()
}

/// A custom rule as the operator defined it.
#[derive(Debug, Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleDefinition {
    /// The identifier a script names the rule by.
    pub id: String,
    pub title: String,
    /// What the rule checks.
    pub description: String,
    pub passes_when: String,
    pub fails_when: String,
    /// How often, in hours, a result is expected. A rule with no result within it is not
    /// reported.
    pub cadence_hours: i32,
    #[sqlx(json)]
    pub created_by: PersonRef,
    pub created_at: DateTime<Utc>,
    /// The definition's version: 1 as defined, one more with each edit. A result keeps the
    /// wording of the version it was reported under.
    pub version: i32,
    /// What the rule judges in the data its source's connector collects; null for a rule a script
    /// reports.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub conditions: Option<Conditions>,
    /// The controls a rule with conditions checks; empty for a rule a script reports.
    pub control_ids: Vec<String>,
    /// Who retired the rule and when; null while it is in use. A retired rule accepts no result
    /// and is no longer expected.
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    pub retirement: Option<CustomRuleRetirement>,
}

/// Who retired a custom rule and when.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleRetirement {
    pub retired_at: DateTime<Utc>,
    pub retired_by: PersonRef,
}

/// SQL: whether a custom rule is reported at `at` (a `timestamptz` expression): its latest result
/// was checked at `latest` (a `timestamptz` expression, `NULL` before the first) and no longer than
/// the rule's cadence, `cadence_hours`, before `at`. Otherwise it is not reported, and it never
/// counts as passed. The catalog, a rule's record and a framework's readiness judge it so.
pub fn reported_at(latest: &str, cadence_hours: &str, at: &str) -> String {
    format!(
        "({latest} IS NOT NULL AND EXTRACT(EPOCH FROM {at} - {latest}) <= {cadence_hours} * 3600.0)"
    )
}

/// SQL: the cadence, in hours, of the definition of the rule `rule` in force at `before`: its version
/// recorded last before then, its first when none was.
pub fn cadence_in_force(before: &str) -> String {
    format!(
        "(SELECT in_force.cadence_hours
          FROM custom_rule_versions in_force
          WHERE (in_force.workspace_id, in_force.rule_id) = (rule.workspace_id, rule.id)
            AND (in_force.version = 1 OR in_force.recorded_at < {before})
          ORDER BY in_force.version DESC
          LIMIT 1)"
    )
}

/// SQL: whether the check `check` of workspace `workspace` (column expressions) is a custom rule's
/// result and that rule is not reported at `at` ([`reported_at`]) or the source the result was
/// judged on is disconnected ([`source_gone`]), judged from the results
/// received before `received_before` (a `timestamptz` expression; every result when it or the
/// value is null) and by the cadence of the rule's definition in force then: its version recorded
/// last before the cut-off, its first when none was, and its current one without a cut-off. An
/// edit made later never changes what a past day showed. False for any other check. A passed
/// check whose rule is not reported does not count as passing: framework readiness and scoped
/// control readiness both judge it so.
pub fn check_not_reported(
    workspace: &str,
    check: &str,
    at: &str,
    received_before: Option<&str>,
) -> String {
    let received = received_before.map_or_else(String::new, |before| {
        format!(" AND ({before} IS NULL OR other.received_at < {before})")
    });
    let cadence = received_before.map_or_else(
        || "rule.cadence_hours".to_owned(),
        |before| {
            format!(
                "(CASE WHEN {before} IS NULL THEN rule.cadence_hours ELSE {} END)",
                cadence_in_force(before)
            )
        },
    );
    let reported = reported_at("latest_result.at", &cadence, at);
    let disconnected = source_gone(
        "pushed.workspace_id",
        "(SELECT record.provider FROM connector_check_records record
          WHERE (record.workspace_id, record.check_id) = (pushed.workspace_id, pushed.check_id))",
        "latest_result.at",
        at,
    );
    format!(
        "COALESCE((
             SELECT NOT {reported} OR {disconnected}
             FROM custom_rule_results pushed
             JOIN custom_rules rule
               ON (rule.workspace_id, rule.id) = (pushed.workspace_id, pushed.rule_id)
             CROSS JOIN LATERAL (
                 SELECT max(result.checked_at) AS at
                 FROM custom_rule_results other
                 JOIN checks result
                   ON (result.workspace_id, result.id) = (other.workspace_id, other.check_id)
                 WHERE (other.workspace_id, other.rule_id) = (rule.workspace_id, rule.id){received}
             ) latest_result
             WHERE (pushed.workspace_id, pushed.check_id) = ({workspace}, {check})
         ), FALSE)"
    )
}

/// The columns of a definition, from `custom_rules rule`.
pub fn definition_columns() -> String {
    format!(
        "rule.id, rule.title, rule.description, rule.passes_when, rule.fails_when,
         rule.cadence_hours, {created_by} AS created_by, rule.created_at, rule.version,
         rule.conditions, rule.control_ids::text[] AS control_ids,
         CASE WHEN rule.retired_at IS NOT NULL THEN jsonb_build_object(
             'retiredAt', rule.retired_at, 'retiredBy', {retired_by}) END AS retirement",
        created_by = person_json("rule.workspace_id", "rule.created_by_member_id"),
        retired_by = person_json("rule.workspace_id", "rule.retired_by_member_id"),
    )
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomRuleList {
    access: Member,
    /// The custom rules in use a script reports, by identifier, a page at a time.
    rules: Vec<CustomRuleDefinition>,
    /// Pass as `after` to read the next page.
    #[schema(required = true)]
    next_after: Option<String>,
}

#[utoipa::path(
    get, path = "/api/custom-rules", operation_id = "listCustomRules",
    params(
        ("after" = Option<String>, Query, description = "The nextAfter value of the previous page")
    ),
    responses(
        (status = 200, description = "The workspace's custom rules in use that a script reports, by identifier, a page at a time; retired rules and tests on connected data are left out", body = CustomRuleList),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The rules could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<AfterQuery>, QueryRejection>,
) -> Result<Json<CustomRuleList>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let after = after_cursor(query)?;
    let mut rules = sqlx::query_as::<_, CustomRuleDefinition>(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM custom_rules rule
         WHERE rule.workspace_id = $1 AND rule.retired_at IS NULL AND rule.conditions IS NULL
           AND ($2::text IS NULL OR rule.id COLLATE \"C\" > $2)
         ORDER BY rule.id COLLATE \"C\"
         LIMIT $3",
        definition_columns()
    )))
    .bind(&member.workspace_id)
    .bind(after.as_deref())
    .bind(i64::try_from(PAGE_SIZE + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let next_after = (rules.len() > PAGE_SIZE)
        .then(|| {
            rules.truncate(PAGE_SIZE);
            rules.last().map(|rule| rule.id.clone())
        })
        .flatten();
    Ok(Json(CustomRuleList {
        access: member,
        rules,
        next_after,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCustomRule {
    request_id: String,
    /// Lowercase letters and digits in words joined by dots or hyphens, such as
    /// `backups.restore-tested`. It cannot be a shipped rule's identifier and never changes.
    id: String,
    title: String,
    description: String,
    passes_when: String,
    fails_when: String,
    /// How often, in hours, a result is expected: a whole number above zero.
    cadence_hours: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreatedCustomRule {
    access: Member,
    rule: CustomRuleDefinition,
}

struct ValidRule {
    request_id: String,
    id: String,
    title: String,
    description: String,
    passes_when: String,
    fails_when: String,
    cadence_hours: i32,
}

impl CreateCustomRule {
    fn validate(self) -> Result<ValidRule, AppError> {
        let invalid = || invalid_code(ErrorCode::InvalidCustomRule);
        if !valid_id(&self.request_id) || !valid_rule_id(&self.id) || self.cadence_hours < 1 {
            return Err(invalid());
        }
        Ok(ValidRule {
            title: bounded(&self.title, TITLE_MAX).ok_or_else(invalid)?,
            description: bounded(&self.description, TEXT_MAX).ok_or_else(invalid)?,
            passes_when: bounded(&self.passes_when, TEXT_MAX).ok_or_else(invalid)?,
            fails_when: bounded(&self.fails_when, TEXT_MAX).ok_or_else(invalid)?,
            request_id: self.request_id,
            id: self.id,
            cadence_hours: self.cadence_hours,
        })
    }
}

async fn definition(
    connection: &mut PgConnection,
    workspace: &str,
    id: &str,
) -> Result<Option<CustomRuleDefinition>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {} FROM custom_rules rule WHERE rule.workspace_id = $1 AND rule.id = $2",
        definition_columns()
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
}

/// The rule the member's earlier request with this request ID defined, when it asked for exactly
/// this rule; `request_id_reused` when it asked for another.
async fn earlier_request(
    connection: &mut PgConnection,
    actor: &Member,
    input: &ValidRule,
) -> Result<Option<String>, AppError> {
    let earlier = sqlx::query_as::<_, (String, bool)>(
        "SELECT id, id = $4 AND title = $5 AND description = $6 AND passes_when = $7
                    AND fails_when = $8 AND cadence_hours = $9
         FROM custom_rules
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&input.id)
    .bind(&input.title)
    .bind(&input.description)
    .bind(&input.passes_when)
    .bind(&input.fails_when)
    .bind(input.cadence_hours)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?;
    match earlier {
        Some((id, true)) => Ok(Some(id)),
        Some((_, false)) => Err(conflict(ErrorCode::RequestIdReused)),
        None => Ok(None),
    }
}

#[utoipa::path(
    post, path = "/api/custom-rules", operation_id = "createCustomRule",
    request_body = CreateCustomRule,
    responses(
        (status = 200, description = "Rule defined and recorded in Activity. Repeating the request ID with the same request returns the rule", body = CreatedCustomRule),
        (status = 400, description = "Invalid identifier, text, cadence or request ID", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 409, description = "The identifier is taken by another custom rule or a shipped rule, or the request ID was used for a different request", body = ApiError),
        (status = 500, description = "The rule could not be defined", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateCustomRule>, JsonRejection>,
) -> Result<Json<CreatedCustomRule>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid_code(ErrorCode::InvalidCustomRule))?;
    let input = input.validate()?;
    let taken = || conflict(ErrorCode::RuleIdTaken);
    let id = match earlier_request(&mut tx, &actor, &input).await? {
        Some(id) => id,
        None => {
            if find(SHIPPED, &input.id).is_some() {
                return Err(taken());
            }
            // Either key may be taken by a request that committed meanwhile: the insert then
            // waits for it, stores nothing, and the request is read again to tell a retry of the
            // same request from a reused request ID or a taken identifier.
            let created = sqlx::query_scalar::<_, String>(
                "INSERT INTO custom_rules (workspace_id, id, title, description, passes_when,
                                           fails_when, cadence_hours, created_by_member_id,
                                           request_id)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT DO NOTHING
                 RETURNING id",
            )
            .bind(&actor.workspace_id)
            .bind(&input.id)
            .bind(&input.title)
            .bind(&input.description)
            .bind(&input.passes_when)
            .bind(&input.fails_when)
            .bind(input.cadence_hours)
            .bind(&actor.member_id)
            .bind(&input.request_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_input)?;
            match created {
                Some(created) => {
                    rule_event(&mut tx, &actor, "custom_rule_created", &created).await?;
                    created
                }
                None => earlier_request(&mut tx, &actor, &input)
                    .await?
                    .ok_or_else(taken)?,
            }
        }
    };
    let rule = definition(&mut tx, &actor.workspace_id, &id)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CreatedCustomRule {
        access: actor,
        rule,
    }))
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SavedCustomRule {
    access: Member,
    rule: CustomRuleDefinition,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseCustomRule {
    request_id: String,
    /// The version the edit was made from, which must still be the rule's current version.
    version: i32,
    title: String,
    description: String,
    passes_when: String,
    fails_when: String,
    /// How often, in hours, a result is expected: a whole number above zero.
    cadence_hours: i32,
}

struct ValidRevision {
    request_id: String,
    version: i32,
    title: String,
    description: String,
    passes_when: String,
    fails_when: String,
    cadence_hours: i32,
}

impl ReviseCustomRule {
    fn validate(self) -> Result<ValidRevision, AppError> {
        let invalid = || invalid_code(ErrorCode::InvalidCustomRule);
        if !valid_id(&self.request_id) || self.version < 1 || self.cadence_hours < 1 {
            return Err(invalid());
        }
        Ok(ValidRevision {
            title: bounded(&self.title, TITLE_MAX).ok_or_else(invalid)?,
            description: bounded(&self.description, TEXT_MAX).ok_or_else(invalid)?,
            passes_when: bounded(&self.passes_when, TEXT_MAX).ok_or_else(invalid)?,
            fails_when: bounded(&self.fails_when, TEXT_MAX).ok_or_else(invalid)?,
            request_id: self.request_id,
            version: self.version,
            cadence_hours: self.cadence_hours,
        })
    }
}

/// The rule's identifier from the path: a path that names no possible rule reads like an unknown
/// rule.
pub(crate) fn rule_path(path: Result<Path<String>, PathRejection>) -> Result<String, AppError> {
    path.ok()
        .map(|Path(rule_id)| rule_id)
        .filter(|rule_id| valid_rule_id(rule_id))
        .ok_or_else(not_found)
}

/// A rule's current state.
#[derive(sqlx::FromRow)]
pub(crate) struct LockedRule {
    pub version: i32,
    pub retired: bool,
    #[sqlx(json(nullable))]
    pub conditions: Option<Conditions>,
}

/// The rule's current state, locked until the transaction ends so edits, results and the
/// retirement of one rule follow each other.
pub(crate) async fn lock_rule(
    connection: &mut PgConnection,
    workspace: &str,
    id: &str,
) -> Result<LockedRule, AppError> {
    sqlx::query_as::<_, LockedRule>(
        "SELECT version, retired_at IS NOT NULL AS retired, conditions FROM custom_rules
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?
    .ok_or_else(not_found)
}

/// Records in Activity what the member did to the rule.
pub(crate) async fn rule_event(
    connection: &mut PgConnection,
    actor: &Member,
    kind: &str,
    rule_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, custom_rule_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(kind)
    .bind(rule_id)
    .execute(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(())
}

pub(crate) async fn saved(
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    actor: Member,
    rule_id: &str,
) -> Result<Json<SavedCustomRule>, AppError> {
    let rule = definition(&mut tx, &actor.workspace_id, rule_id)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(SavedCustomRule {
        access: actor,
        rule,
    }))
}

#[utoipa::path(
    post, path = "/api/custom-rules/{ruleId}/versions", operation_id = "reviseCustomRule",
    params(("ruleId" = String, Path, description = "The custom rule's identifier")),
    request_body = ReviseCustomRule,
    responses(
        (status = 200, description = "A new version of the rule's definition, recorded in Activity. The identifier does not change, and a result keeps the wording of the version it was reported under. Repeating the request ID with the same request returns the rule", body = SavedCustomRule),
        (status = 400, description = "Invalid text, cadence, version or request ID", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unknown rule, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "custom_rule_retired: the rule is retired; revision_changed: the rule has a newer version than the one edited; custom_rule_unchanged: the definition is the current one; request_id_reused: the request ID was used for a different request", body = ApiError),
        (status = 500, description = "The rule could not be changed", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<ReviseCustomRule>, JsonRejection>,
) -> Result<Json<SavedCustomRule>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let rule_id = rule_path(path)?;
    let Json(input) = payload.map_err(|_| invalid_code(ErrorCode::InvalidCustomRule))?;
    let input = input.validate()?;
    let LockedRule {
        version: current,
        retired,
        conditions,
    } = lock_rule(&mut tx, &actor.workspace_id, &rule_id).await?;
    // A test on connected data changes through its conditions, never as text alone.
    if conditions.is_some() {
        return Err(not_found());
    }
    // The member's earlier request with this request ID, for this rule: the same request again
    // returns the rule, another request is refused.
    let earlier = sqlx::query_scalar::<_, bool>(
        "SELECT title = $5 AND description = $6 AND passes_when = $7 AND fails_when = $8
                AND cadence_hours = $9 AND version = $10 + 1
         FROM custom_rule_versions
         WHERE workspace_id = $1 AND rule_id = $2 AND recorded_by_member_id = $3
           AND request_id = $4",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&input.title)
    .bind(&input.description)
    .bind(&input.passes_when)
    .bind(&input.fails_when)
    .bind(input.cadence_hours)
    .bind(input.version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    match earlier {
        Some(true) => return saved(tx, actor, &rule_id).await,
        Some(false) => return Err(conflict(ErrorCode::RequestIdReused)),
        None => {}
    }
    if retired {
        return Err(conflict(ErrorCode::CustomRuleRetired));
    }
    if input.version != current {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    let unchanged = sqlx::query_scalar::<_, bool>(
        "SELECT title = $3 AND description = $4 AND passes_when = $5 AND fails_when = $6
                AND cadence_hours = $7
         FROM custom_rules WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&input.title)
    .bind(&input.description)
    .bind(&input.passes_when)
    .bind(&input.fails_when)
    .bind(input.cadence_hours)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if unchanged {
        return Err(conflict(ErrorCode::CustomRuleUnchanged));
    }
    let next = current + 1;
    sqlx::query(
        "INSERT INTO custom_rule_versions (workspace_id, rule_id, version, title, description,
                                          passes_when, fails_when, cadence_hours,
                                          recorded_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(next)
    .bind(&input.title)
    .bind(&input.description)
    .bind(&input.passes_when)
    .bind(&input.fails_when)
    .bind(input.cadence_hours)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    sqlx::query(
        "UPDATE custom_rules
         SET title = $3, description = $4, passes_when = $5, fails_when = $6, cadence_hours = $7,
             version = $8
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&input.title)
    .bind(&input.description)
    .bind(&input.passes_when)
    .bind(&input.fails_when)
    .bind(input.cadence_hours)
    .bind(next)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    rule_event(&mut tx, &actor, "custom_rule_revised", &rule_id).await?;
    saved(tx, actor, &rule_id).await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetireCustomRule {
    request_id: String,
}

#[utoipa::path(
    post, path = "/api/custom-rules/{ruleId}/retire", operation_id = "retireCustomRule",
    params(("ruleId" = String, Path, description = "The custom rule's identifier")),
    request_body = RetireCustomRule,
    responses(
        (status = 200, description = "Rule retired and recorded in Activity: it accepts no result, is no longer expected and leaves the default lists; its results stay and the open remediation task of a test on connected data closes. Repeating the request ID returns the rule", body = SavedCustomRule),
        (status = 400, description = "Invalid request ID", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unknown rule, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "custom_rule_retired: the rule was already retired by another request", body = ApiError),
        (status = 500, description = "The rule could not be retired", body = ApiError)
    )
)]
pub async fn retire(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<RetireCustomRule>, JsonRejection>,
) -> Result<Json<SavedCustomRule>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let rule_id = rule_path(path)?;
    let Json(input) = payload.map_err(|_| invalid_code(ErrorCode::InvalidCustomRule))?;
    if !valid_id(&input.request_id) {
        return Err(invalid_code(ErrorCode::InvalidCustomRule));
    }
    if lock_rule(&mut tx, &actor.workspace_id, &rule_id)
        .await?
        .retired
    {
        let same = sqlx::query_scalar::<_, bool>(
            "SELECT retired_by_member_id = $3 AND retirement_request_id = $4
             FROM custom_rules WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&actor.workspace_id)
        .bind(&rule_id)
        .bind(&actor.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if !same {
            return Err(conflict(ErrorCode::CustomRuleRetired));
        }
        return saved(tx, actor, &rule_id).await;
    }
    sqlx::query(
        "UPDATE custom_rules
         SET retired_at = statement_timestamp(), retired_by_member_id = $3,
             retirement_request_id = $4
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    // A retired test on connected data is no current test of its connector any more.
    sqlx::query("DELETE FROM live_connector_heads WHERE workspace_id = $1 AND rule_id = $2")
        .bind(&actor.workspace_id)
        .bind(&rule_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
    close_tasks(&mut tx, &actor, &rule_id)
        .await
        .map_err(database_input)?;
    rule_event(&mut tx, &actor, "custom_rule_retired", &rule_id).await?;
    saved(tx, actor, &rule_id).await
}

/// Why the task of a retired test closed.
const RETIRED_TASK_NOTE: &str = "The test was retired.";

/// Closes the open remediation tasks of a test on connected data that `actor` retired: no later
/// run can close them any more.
async fn close_tasks(
    connection: &mut PgConnection,
    actor: &Member,
    rule_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH closed AS (
             UPDATE remediation_tasks task
             SET closure_note = $4, verified_by = $3, verified_at = statement_timestamp()
             WHERE task.workspace_id = $1 AND task.source_kind = 'connector_check'
               AND task.failure_check_id IN (
                   SELECT result.check_id FROM custom_rule_results result
                   WHERE result.workspace_id = $1 AND result.rule_id = $2
                     AND result.evaluation IS NOT NULL)
               AND {TASK_OPEN}
             RETURNING task.workspace_id, task.id
         )
         INSERT INTO remediation_task_history (workspace_id, task_id, kind, actor_member_id, note)
         SELECT workspace_id, id, 'verified', $3, $4 FROM closed"
    )))
    .bind(&actor.workspace_id)
    .bind(rule_id)
    .bind(&actor.member_id)
    .bind(RETIRED_TASK_NOTE)
    .execute(connection)
    .await?;
    Ok(())
}

/// The outcome a script reports.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = CustomReportedOutcome)]
pub enum ReportedOutcome {
    Passed,
    Failed,
    InsufficientEvidence,
    NotApplicable,
}

impl ReportedOutcome {
    fn status(self) -> CheckStatus {
        match self {
            Self::Passed => CheckStatus::Passed,
            Self::Failed => CheckStatus::Failed,
            Self::InsufficientEvidence => CheckStatus::InsufficientEvidence,
            Self::NotApplicable => CheckStatus::NotApplicable,
        }
    }
}

/// Whether the script read everything the rule covers for the subject. A statement with any other
/// member is refused.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum CoverageStatement {
    Complete {},
    /// Part of what the rule covers was not read; the reason says what and why.
    Incomplete {
        #[serde(deserialize_with = "reason")]
        reason: String,
    },
}

// The tag makes serde read the statement as a whole and lose the place inside it.
open_compliance_core::named_fields! { reason: String = "reason" }

/// In the contract, one object per state, each refusing any other member.
impl PartialSchema for CoverageStatement {
    fn schema() -> RefOr<Schema> {
        let state = |value: &str| {
            ObjectBuilder::new()
                .schema_type(Type::String)
                .enum_values(Some([value.to_owned()]))
        };
        let closed = || Some(AdditionalProperties::<Schema>::FreeForm(false));
        OneOfBuilder::new()
            .item(
                ObjectBuilder::new()
                    .property("state", state("complete"))
                    .required("state")
                    .additional_properties(closed()),
            )
            .item(
                ObjectBuilder::new()
                    .description(Some(
                        "Part of what the rule covers was not read; the reason says what and why.",
                    ))
                    .property("reason", ObjectBuilder::new().schema_type(Type::String))
                    .property("state", state("incomplete"))
                    .required("reason")
                    .required("state")
                    .additional_properties(closed()),
            )
            .description(Some(
                "Whether the script read everything the rule covers for the subject.",
            ))
            .into()
    }
}

impl ToSchema for CoverageStatement {
    fn name() -> Cow<'static, str> {
        Cow::Borrowed("CustomCoverageStatement")
    }
}

/// The coverage rule every connector result follows, applied to a pushed result: only complete
/// coverage keeps the reported outcome; a failure in an incomplete read stays a failure; anything
/// else, and every result without a coverage statement, is insufficient evidence.
pub fn settle(coverage: ResultCoverage, reported: ReportedOutcome) -> CheckStatus {
    match (coverage, reported) {
        (ResultCoverage::Complete, reported) => reported.status(),
        (ResultCoverage::Incomplete, ReportedOutcome::Failed) => CheckStatus::Failed,
        _ => CheckStatus::InsufficientEvidence,
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PushedObservation {
    label: String,
    detail: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PushResult {
    /// What the result is about, such as a host, an account or a backup set.
    subject: String,
    /// When the script observed the result, in a year from 1 to 9999. A time after the server
    /// received it counts as the time it was received.
    observed_at: DateTime<Utc>,
    outcome: ReportedOutcome,
    /// Without it, the result is stored as insufficient evidence.
    #[serde(default)]
    coverage: Option<CoverageStatement>,
    #[serde(default)]
    observations: Vec<PushedObservation>,
}

/// A result as the server stored it.
#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct PushedResult {
    /// The check the result is stored as.
    result_id: String,
    rule_id: String,
    subject: String,
    /// The stored outcome, after the coverage rule.
    outcome: CheckStatus,
    reported_outcome: CheckStatus,
    coverage: ResultCoverage,
    #[schema(required = true)]
    coverage_reason: Option<String>,
    observed_at: DateTime<Utc>,
    received_at: DateTime<Utc>,
}

struct ValidResult {
    subject: String,
    observed_at: DateTime<Utc>,
    outcome: ReportedOutcome,
    coverage: ResultCoverage,
    coverage_reason: Option<String>,
    observations: Vec<(String, String)>,
}

impl PushResult {
    fn validate(self) -> Result<ValidResult, AppError> {
        let checked = |value: &str, max: usize, field: &str| {
            bounded(value, max).ok_or_else(|| invalid_field(field))
        };
        // The time is stored as an ISO 8601 timestamp, whose years run from 1 to 9999.
        if !(1..=9999).contains(&self.observed_at.year()) {
            return Err(invalid_field("observedAt"));
        }
        let (coverage, coverage_reason) = match self.coverage {
            None => (ResultCoverage::NotStated, None),
            Some(CoverageStatement::Complete {}) => (ResultCoverage::Complete, None),
            Some(CoverageStatement::Incomplete { reason }) => (
                ResultCoverage::Incomplete,
                Some(checked(&reason, TEXT_MAX, "coverage.reason")?),
            ),
        };
        let observations = self
            .observations
            .iter()
            .enumerate()
            .map(|(index, observation)| {
                let field = |name| format!("observations[{index}].{name}");
                Ok((
                    checked(&observation.label, TITLE_MAX, &field("label"))?,
                    checked(&observation.detail, TEXT_MAX, &field("detail"))?,
                ))
            })
            .collect::<Result<Vec<_>, AppError>>()?;
        Ok(ValidResult {
            subject: checked(&self.subject, SUBJECT_MAX, "subject")?,
            observed_at: self.observed_at,
            outcome: self.outcome,
            coverage,
            coverage_reason,
            observations,
        })
    }
}

const STORED_RESULT: &str = "SELECT result.check_id AS result_id, result.rule_id, result.subject,
            checks.status AS outcome, result.reported_outcome, result.coverage,
            result.coverage_reason, result.observed_at, result.received_at
     FROM custom_rule_results result
     JOIN checks ON (checks.workspace_id, checks.id) = (result.workspace_id, result.check_id)";

#[utoipa::path(
    post, path = "/api/v1/custom-rules/{ruleId}/results", operation_id = "pushCustomRuleResult",
    params(
        ("ruleId" = String, Path, description = "The custom rule's identifier"),
        ("Idempotency-Key" = String, Header, description = "Lowercase letters, digits, hyphens and underscores, at most 64. The same key sent again with the same request returns the result it created and creates nothing")
    ),
    request_body = PushResult,
    responses(
        (status = 201, description = "Result stored as a self-reported check and recorded in Activity under the token's name. A result whose coverage is incomplete or not stated is stored as insufficient evidence, or as failed when it reports a failure with incomplete coverage", body = PushedResult),
        (status = 200, description = "The idempotency key was sent before with the same request: the result it created", body = PushedResult),
        (status = 400, description = "Missing, repeated or invalid idempotency key, or an invalid result, whose field `field` and `problem` name", body = InvalidFieldError),
        (status = 403, description = "scope_not_granted, recorded in Activity: the token does not name this custom rule, the rule does not exist, or the path names no rule", body = ApiError),
        (status = 404, description = "Token routes are unavailable in public demo mode", body = ApiError),
        (status = 409, description = "idempotency_key_reused: the idempotency key was sent before with a different request; custom_rule_retired: the rule is retired and takes no new result", body = ApiError),
        (status = 413, description = "The body is too large", body = ApiError),
        (status = 500, description = "The result could not be stored", body = ApiError)
    )
)]
pub async fn push(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<(StatusCode, Json<PushedResult>), AppError> {
    let (mut tx, token) = api_tokens::guard(&state, &headers).await?;
    // A path that names no possible rule is refused like a rule outside the token's scope.
    let Some(rule_id) = path
        .ok()
        .map(|Path(rule_id)| rule_id)
        .filter(|rule_id| valid_rule_id(rule_id))
    else {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    };
    // The rule stays locked until the result is stored: a retirement or an edit committing
    // meanwhile is waited for, so no result lands after a retirement or under a replaced version.
    let rule = sqlx::query_as::<_, (String, String, String, i32, bool)>(
        "SELECT rule.title, rule.description, rule.passes_when, rule.version,
                rule.retired_at IS NOT NULL
         FROM api_token_custom_rules granted
         JOIN custom_rules rule
           ON (rule.workspace_id, rule.id) = (granted.workspace_id, granted.rule_id)
         WHERE granted.workspace_id = $1 AND granted.token_id = $2 AND granted.rule_id = $3
         FOR SHARE OF rule",
    )
    .bind(&token.workspace_id)
    .bind(token.principal_id())
    .bind(&rule_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    let Some((title, description, passes_when, version, retired)) = rule else {
        return Err(api_tokens::refuse_out_of_scope(tx, &token).await);
    };
    // Exactly one key: a request that carries several names no single result.
    let mut keys = headers.get_all(IDEMPOTENCY_KEY_HEADER).iter();
    let key = keys
        .next()
        .filter(|_| keys.next().is_none())
        .and_then(|value| value.to_str().ok())
        .filter(|key| valid_id(key))
        .ok_or_else(|| invalid_code(ErrorCode::IdempotencyKeyRequired))?
        .to_owned();
    let body = body.map_err(refused_bytes)?;
    let invalid = || invalid_code(ErrorCode::InvalidResult);
    let mut request: Value = serde_json::from_slice(&body).map_err(|_| invalid())?;
    request.sort_all_objects();
    let canonical = serde_json::to_vec(&request).map_err(|_| invalid())?;
    let request_digest = Sha256::new()
        .chain_update(rule_id.as_bytes())
        .chain_update([0])
        .chain_update(&canonical)
        .finalize()
        .to_vec();
    let input = read_fields::<PushResult>(&request)
        .and_then(PushResult::validate)
        .map_err(|error| error.invalid_as(ErrorCode::InvalidResult))?;
    let check_id = format!(
        "custom-{}",
        hex_lower(
            Sha256::new()
                .chain_update(token.workspace_id.as_bytes())
                .chain_update([0])
                .chain_update(token.principal_id().to_be_bytes())
                .chain_update([0])
                .chain_update(key.as_bytes())
                .finalize()
        )
    );
    let outcome = settle(input.coverage, input.outcome);
    // A retired rule takes no new result; a key it took before still returns its result.
    let created = !retired
        && sqlx::query_scalar::<_, String>(
            "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at,
                                 status, rule)
             VALUES ($1, $2, $3, $4, $5, LEAST($6, statement_timestamp()), $7, $8)
             ON CONFLICT (workspace_id, id) DO NOTHING
             RETURNING id",
        )
        .bind(&token.workspace_id)
        .bind(&check_id)
        .bind(&title)
        .bind(&description)
        .bind(&input.subject)
        .bind(input.observed_at)
        .bind(outcome)
        .bind(&passes_when)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_input)?
        .is_some();
    let status = if created {
        let labels: Vec<&str> = input
            .observations
            .iter()
            .map(|(label, _)| label.as_str())
            .collect();
        let details: Vec<&str> = input
            .observations
            .iter()
            .map(|(_, detail)| detail.as_str())
            .collect();
        sqlx::query(
            "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
             SELECT $1, $2 || ':' || facts.position, $2, facts.label, facts.detail,
                    LEAST($5, statement_timestamp()), $6
             FROM unnest($3::text[], $4::text[]) WITH ORDINALITY AS facts(label, detail, position)",
        )
        .bind(&token.workspace_id)
        .bind(&check_id)
        .bind(&labels)
        .bind(&details)
        .bind(input.observed_at)
        .bind(format!("Self-reported through the API token {}", token.name))
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        sqlx::query(
            "INSERT INTO custom_rule_results (workspace_id, check_id, rule_id, rule_version,
                                              api_token_id, idempotency_key, request_digest,
                                              subject, reported_outcome, observed_at, coverage,
                                              coverage_reason)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(&token.workspace_id)
        .bind(&check_id)
        .bind(&rule_id)
        .bind(version)
        .bind(token.principal_id())
        .bind(&key)
        .bind(&request_digest)
        .bind(&input.subject)
        .bind(input.outcome.status())
        .bind(input.observed_at)
        .bind(input.coverage)
        .bind(&input.coverage_reason)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        if let Some(alert_outcome) = match outcome {
            CheckStatus::Failed => Some(crate::connector_contract::Outcome::Failed),
            CheckStatus::InsufficientEvidence => {
                Some(crate::connector_contract::Outcome::InsufficientEvidence)
            }
            _ => None,
        } {
            let txid: i64 = sqlx::query_scalar("SELECT txid_current()")
                .fetch_one(&mut *tx)
                .await
                .map_err(database_unavailable)?;
            let batch_key = format!("check_failed:custom:{rule_id}:tx:{txid}");
            crate::connector_contract::store::emit_check_failed_if_eligible(
                &mut tx,
                &token.workspace_id,
                &check_id,
                &title,
                alert_outcome,
                &batch_key,
                crate::connector_contract::store::CheckAlertSubject::CustomRule {
                    rule_id: &rule_id,
                    subject: &input.subject,
                },
            )
            .await
            .map_err(database_unavailable)?;
        }
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, custom_rule_id,
                                        check_id)
             VALUES ($1, $2, 'api_token_result_pushed', $3, $4, $5)",
        )
        .bind(&token.workspace_id)
        .bind(&token.actor_id)
        .bind(token.principal_id())
        .bind(&rule_id)
        .bind(&check_id)
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        StatusCode::CREATED
    } else {
        let same = sqlx::query_scalar::<_, bool>(
            "SELECT rule_id = $3 AND request_digest = $4 FROM custom_rule_results
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&token.workspace_id)
        .bind(&check_id)
        .bind(&rule_id)
        .bind(&request_digest)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        match same {
            Some(true) => {}
            None if retired => return Err(conflict(ErrorCode::CustomRuleRetired)),
            _ => return Err(conflict(ErrorCode::IdempotencyKeyReused)),
        }
        StatusCode::OK
    };
    let stored = sqlx::query_as::<_, PushedResult>(sqlx::AssertSqlSafe(format!(
        "{STORED_RESULT} WHERE result.workspace_id = $1 AND result.check_id = $2"
    )))
    .bind(&token.workspace_id)
    .bind(&check_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((status, Json(stored)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_coverage_statement_with_any_other_member_is_refused() {
        let statement =
            |value: serde_json::Value| serde_json::from_value::<CoverageStatement>(value);
        assert_eq!(
            statement(serde_json::json!({ "state": "complete" })).unwrap(),
            CoverageStatement::Complete {}
        );
        for refused in [
            serde_json::json!({ "state": "complete", "reason": "Two shards timed out." }),
            serde_json::json!({ "state": "incomplete", "reason": "Two shards.", "shards": 2 }),
        ] {
            assert!(
                statement(refused.clone()).is_err(),
                "{refused} was accepted"
            );
        }
    }
}
