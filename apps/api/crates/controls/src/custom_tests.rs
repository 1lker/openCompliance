//! Custom tests on connected data: an operator picks a connected source and the conditions its
//! resources must meet, sees what the test finds in the data collected last, and turns it on. The
//! test is a custom rule with conditions (`custom_rules`): it keeps the same versions, retirement
//! and Activity records, but Open Compliance judges it itself after each collection instead of
//! taking results from a script. See `evaluate` for the judging.

use axum::{
    Json,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::HeaderMap,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    checks::PASS_COUNTS_DAYS,
    checks::{CheckStatus, REMEDIATION_OWNERS},
    control_register::{PAGE_SIZE, TEXT_MAX, TITLE_MAX},
    custom_lists::{self, Column, ColumnType},
    custom_rules::{
        RULE_ID_MAX, SavedCustomRule, bounded, lock_rule, rule_event, rule_path, saved,
    },
    errors::{conflict, database_input, database_unavailable, invalid_code, not_found},
    valid_id, validation,
};

pub mod conditions;
pub mod evaluate;
pub mod source;

use conditions::Conditions;
use evaluate::Evaluation;
use source::{Field, MatchKey, Operator, Place, SOURCES, Source, SourceList, ValueType};

/// What every custom test's identifier starts with; the rest comes from its title.
pub const RULE_ID_PREFIX: &str = "custom.";
/// The most characters of the title an identifier keeps, leaving room for a number.
const SLUG_MAX: usize = RULE_ID_MAX / 2;
/// Hours a result counts for: as long as a connector's own test.
const CADENCE_HOURS: i32 = PASS_COUNTS_DAYS * 24;

/// A fact a condition may read, and how it may be compared.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestFieldChoice)]
struct FieldChoice {
    field: Field,
    /// The column's name, for `column` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    operators: &'static [Operator],
    value_type: ValueType,
    /// The values a choice accepts; empty for any other type.
    options: &'static [&'static str],
}

impl FieldChoice {
    fn new(field: Field) -> Self {
        Self {
            field,
            key: None,
            operators: field.operators(),
            value_type: field.value_type(),
            options: field.options(),
        }
    }

    fn column(Column { name, kind }: Column) -> Self {
        // Nothing can be compared with a column that never held a value.
        let (operators, value_type) = kind.map_or(
            (&[Operator::IsSet, Operator::IsNotSet][..], ValueType::None),
            ColumnType::choices,
        );
        Self {
            key: Some(name),
            operators,
            value_type,
            ..Self::new(Field::Column)
        }
    }
}

/// A connected source and what a test can read from it.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = CustomTestSourceChoice)]
struct SourceChoice {
    source: Source,
    /// The list, for `custom_list` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_list: Option<SourceList>,
    /// Resources the latest collection holds.
    resources: i64,
    collected_at: DateTime<Utc>,
    /// Whether the latest collection read the whole source. If not, a test on it finds
    /// insufficient evidence.
    complete: bool,
    fields: Vec<FieldChoice>,
    /// What its records can be matched to those of another source by.
    match_keys: Vec<MatchKey>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomTestSources {
    access: Member,
    /// Only sources whose connector is connected and has collected resources at least once, and the
    /// lists the workspace sent at least once.
    sources: Vec<SourceChoice>,
    /// The sources left out of `sources` although they are connected: they were not read since. A
    /// test on one runs after its next read.
    waiting: Vec<Source>,
}

#[utoipa::path(
    get, path = "/api/custom-tests/sources", operation_id = "listCustomTestSources",
    tag = "custom_rules",
    responses(
        (status = 200, description = "The connected sources a custom test can judge, each with its latest collection and the facts a condition may read", body = CustomTestSources),
        (status = 404, description = "Unavailable in the public demo", body = ApiError),
        (status = 500, description = "The sources could not be read", body = ApiError)
    )
)]
pub async fn sources(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<CustomTestSources>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let mut sources = Vec::new();
    let mut waiting = Vec::new();
    for source in SOURCES {
        if source == Source::CustomList {
            sources.extend(list_choices(&mut tx, &member.workspace_id).await?);
            continue;
        }
        let place = Place::new(source, None);
        let Some(collected) = evaluate::collected(&mut tx, &member.workspace_id, place)
            .await
            .map_err(database_unavailable)?
        else {
            if evaluate::awaits_read(&mut tx, &member.workspace_id, source)
                .await
                .map_err(database_unavailable)?
            {
                waiting.push(source);
            }
            continue;
        };
        sources.push(SourceChoice {
            source,
            source_list: None,
            resources: evaluate::listed(&mut tx, &member.workspace_id, source, &collected)
                .await
                .map_err(database_unavailable)?,
            collected_at: collected.collected_at,
            complete: collected.complete,
            fields: source.fields().into_iter().map(FieldChoice::new).collect(),
            match_keys: source.match_keys().to_vec(),
        });
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CustomTestSources {
        access: member,
        sources,
        waiting,
    }))
}

/// The lists the workspace has sent, each with the columns and match keys its records hold.
async fn list_choices(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<SourceChoice>, AppError> {
    let lists = custom_lists::sent_lists(connection, workspace)
        .await
        .map_err(database_unavailable)?;
    Ok(lists
        .into_iter()
        .map(|list| SourceChoice {
            source: Source::CustomList,
            source_list: Some(SourceList {
                id: list.id,
                name: list.name,
            }),
            resources: i64::from(list.record_count),
            collected_at: list.read_at,
            complete: list.complete,
            fields: list
                .columns
                .0
                .into_iter()
                .map(FieldChoice::column)
                .chain(list.has_name.then(|| FieldChoice::new(Field::Name)))
                .chain(list.has_email.then(|| FieldChoice::new(Field::Email)))
                .collect(),
            match_keys: [
                (list.has_email, MatchKey::Email),
                (list.has_name, MatchKey::Name),
                (list.has_serial_number, MatchKey::SerialNumber),
            ]
            .into_iter()
            .filter_map(|(held, key)| held.then_some(key))
            .collect(),
        })
        .collect())
}

/// The conditions with the current name of each list they name. An unknown list is refused as not
/// found, and a known one can't be removed until the transaction ends.
async fn with_list_names(
    connection: &mut PgConnection,
    workspace: &str,
    mut conditions: Conditions,
) -> Result<Conditions, AppError> {
    for list in conditions.lists_mut() {
        let id = validation::positive_id(&list.id).map_err(|_| invalid())?;
        list.id = id.to_string();
        list.name = custom_lists::name_for_use(connection, workspace, id)
            .await
            .map_err(database_unavailable)?
            .ok_or_else(not_found)?;
    }
    Ok(conditions)
}

fn invalid() -> AppError {
    invalid_code(ErrorCode::InvalidCustomRule)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreviewCustomTest {
    conditions: Conditions,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CustomTestPreview {
    access: Member,
    /// The result the test would record now.
    result: CheckStatus,
    evaluation: Evaluation,
}

#[utoipa::path(
    post, path = "/api/custom-tests/preview", operation_id = "previewCustomTest",
    tag = "custom_rules",
    request_body = PreviewCustomTest,
    responses(
        (status = 200, description = "What the conditions find in the data collected last. Nothing is recorded", body = CustomTestPreview),
        (status = 400, description = "Conditions the source cannot answer", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "The source is not connected, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "source_not_read_yet: the source is connected but was not read since", body = ApiError),
        (status = 500, description = "The preview could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PreviewCustomTest>, JsonRejection>,
) -> Result<Json<CustomTestPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let conditions = with_list_names(&mut tx, &member.workspace_id, input.conditions)
        .await?
        .normalized()
        .ok_or_else(invalid)?;
    let Some(read) = evaluate::read(&mut tx, &member.workspace_id, &conditions)
        .await
        .map_err(database_unavailable)?
        .filter(evaluate::Read::has_every_source)
    else {
        return Err(source_missing(&mut tx, &member.workspace_id, &conditions).await?);
    };
    let judged = evaluate::judge(&mut tx, &member.workspace_id, &conditions, read)
        .await
        .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(CustomTestPreview {
        access: member,
        result: evaluate::status(judged.outcome),
        evaluation: judged.evaluation,
    }))
}

/// Why `conditions` cannot be judged while a source they name has no collection: it only waits for
/// its next read, or it is not connected. With two sources, one that is not connected is said first.
async fn source_missing(
    connection: &mut PgConnection,
    workspace: &str,
    conditions: &Conditions,
) -> Result<AppError, AppError> {
    let compared = conditions.compared_with.as_ref().map(|with| with.place());
    for place in std::iter::once(conditions.place()).chain(compared) {
        let is_read = evaluate::collected(connection, workspace, place)
            .await
            .map_err(database_unavailable)?
            .is_some();
        if !is_read
            && !evaluate::awaits_read(connection, workspace, place.source)
                .await
                .map_err(database_unavailable)?
        {
            return Ok(not_found());
        }
    }
    Ok(conflict(ErrorCode::SourceNotReadYet))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateCustomTest {
    request_id: String,
    title: String,
    /// What the test checks and why; the conditions as a sentence when absent.
    #[serde(default)]
    description: Option<String>,
    conditions: Conditions,
    /// The member who answers for its failures; the first control's owner when absent.
    #[serde(default)]
    owner_member_id: Option<String>,
    /// The controls the test checks.
    #[schema(max_items = 30)]
    control_ids: Vec<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReviseCustomTest {
    request_id: String,
    /// The version the edit was made from, which must still be the test's current version.
    version: i32,
    title: String,
    /// What the test checks and why; the conditions as a sentence when absent.
    #[serde(default)]
    description: Option<String>,
    /// The source cannot change: a test on another source is another test.
    conditions: Conditions,
    /// The controls the test checks.
    #[schema(max_items = 30)]
    control_ids: Vec<String>,
}

/// A definition ready to store.
struct Definition {
    title: String,
    description: String,
    passes_when: String,
    fails_when: String,
    conditions: Conditions,
    control_ids: Vec<i64>,
}

impl Definition {
    fn validate(
        title: &str,
        description: Option<&str>,
        conditions: Conditions,
        control_ids: &[String],
    ) -> Result<Self, AppError> {
        let conditions = conditions.normalized().ok_or_else(invalid)?;
        let passes_when = conditions.passes_when_text();
        if control_ids.len() > PAGE_SIZE {
            return Err(invalid());
        }
        let mut control_ids = control_ids
            .iter()
            .map(|id| validation::positive_id(id).map_err(|_| invalid()))
            .collect::<Result<Vec<_>, _>>()?;
        control_ids.sort_unstable();
        control_ids.dedup();
        let description = match description.map(str::trim).filter(|text| !text.is_empty()) {
            Some(text) => bounded(text, TEXT_MAX).ok_or_else(invalid)?,
            None => passes_when.clone(),
        };
        Ok(Self {
            title: bounded(title, TITLE_MAX).ok_or_else(invalid)?,
            description,
            fails_when: conditions.fails_when_text(),
            passes_when,
            conditions,
            control_ids,
        })
    }

    /// Refuses a control the workspace does not have, as if it did not exist.
    async fn require_controls(
        &self,
        connection: &mut PgConnection,
        workspace: &str,
    ) -> Result<(), AppError> {
        let known: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM program_controls WHERE workspace_id = $1 AND id = ANY($2)",
        )
        .bind(workspace)
        .bind(&self.control_ids)
        .fetch_one(connection)
        .await
        .map_err(database_unavailable)?;
        if usize::try_from(known).ok() != Some(self.control_ids.len()) {
            return Err(not_found());
        }
        Ok(())
    }
}

/// Records the first result of a version just stored. A source that is not connected, the test's own
/// or the one it compares with, refuses the version, so no version stands on the result of an
/// earlier one.
async fn judge_new_version(
    connection: &mut PgConnection,
    workspace: &str,
    rule_id: &str,
    conditions: &Conditions,
) -> Result<(), AppError> {
    evaluate::read(connection, workspace, conditions)
        .await
        .map_err(database_unavailable)?
        .filter(evaluate::Read::has_every_source)
        .ok_or_else(not_found)?;
    let recorded = evaluate::run(connection, workspace, rule_id)
        .await
        .map_err(database_unavailable)?;
    recorded.then_some(()).ok_or_else(not_found)
}

/// The title as an identifier: its ASCII letters and digits in words joined by hyphens.
fn slug(title: &str) -> String {
    let lower = title.to_lowercase();
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();
    let mut slug = words.join("-");
    slug.truncate(SLUG_MAX);
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() { "test" } else { slug }.to_owned()
}

/// The test the member's earlier request with this request ID created, when it asked for exactly
/// this definition; `request_id_reused` when it asked for another.
async fn earlier_request(
    connection: &mut PgConnection,
    actor: &Member,
    request_id: &str,
    definition: &Definition,
) -> Result<Option<String>, AppError> {
    let earlier = sqlx::query_as::<_, (String, bool)>(
        "SELECT rule_id, COALESCE(title = $4 AND description = $5 AND conditions = $6
                                  AND control_ids = $7, FALSE)
         FROM custom_rule_versions
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3
           AND version = 1",
    )
    .bind(&actor.workspace_id)
    .bind(&actor.member_id)
    .bind(request_id)
    .bind(&definition.title)
    .bind(&definition.description)
    .bind(DbJson(&definition.conditions))
    .bind(&definition.control_ids)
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
    post, path = "/api/custom-tests", operation_id = "createCustomTest",
    tag = "custom_rules",
    request_body = CreateCustomTest,
    responses(
        (status = 200, description = "Test turned on, judged against the data collected last and recorded in Activity. Repeating the request ID with the same request returns the test", body = SavedCustomRule),
        (status = 400, description = "Invalid text or request ID, or conditions the source cannot answer", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "The source is not connected or was never collected, an unknown control or owner, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "The request ID was used for a different request", body = ApiError),
        (status = 500, description = "The test could not be created", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateCustomTest>, JsonRejection>,
) -> Result<Json<SavedCustomRule>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let owner = input.owner_member_id.as_deref();
    if !valid_id(&input.request_id) || owner.is_some_and(|owner| !valid_id(owner)) {
        return Err(invalid());
    }
    let conditions = with_list_names(&mut tx, &actor.workspace_id, input.conditions).await?;
    let definition = Definition::validate(
        &input.title,
        input.description.as_deref(),
        conditions,
        &input.control_ids,
    )?;
    if let Some(id) = earlier_request(&mut tx, &actor, &input.request_id, &definition).await? {
        return saved(tx, actor, &id).await;
    }
    definition
        .require_controls(&mut tx, &actor.workspace_id)
        .await?;
    if let Some(owner) = owner {
        access::require_admitted_member(&mut tx, &actor.workspace_id, owner, &REMEDIATION_OWNERS)
            .await?;
    }
    let base = format!("{RULE_ID_PREFIX}{}", slug(&definition.title));
    let mut number = 1_u32;
    let id = loop {
        let id = if number == 1 {
            base.clone()
        } else {
            format!("{base}-{number}")
        };
        let created = sqlx::query_scalar::<_, String>(
            "INSERT INTO custom_rules (workspace_id, id, title, description, passes_when,
                                       fails_when, cadence_hours, conditions, control_ids,
                                       created_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
             ON CONFLICT DO NOTHING
             RETURNING id",
        )
        .bind(&actor.workspace_id)
        .bind(&id)
        .bind(&definition.title)
        .bind(&definition.description)
        .bind(&definition.passes_when)
        .bind(&definition.fails_when)
        .bind(CADENCE_HOURS)
        .bind(DbJson(&definition.conditions))
        .bind(&definition.control_ids)
        .bind(&actor.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_input)?;
        if let Some(created) = created {
            break created;
        }
        // The same request committed meanwhile, or another rule has the identifier.
        if let Some(id) = earlier_request(&mut tx, &actor, &input.request_id, &definition).await? {
            return saved(tx, actor, &id).await;
        }
        number += 1;
    };
    if let Some(owner) = owner {
        sqlx::query(
            "INSERT INTO test_owners (workspace_id, rule_id, owner_member_id, set_by_member_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&actor.workspace_id)
        .bind(&id)
        .bind(owner)
        .bind(&actor.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
    }
    rule_event(&mut tx, &actor, "custom_rule_created", &id).await?;
    judge_new_version(&mut tx, &actor.workspace_id, &id, &definition.conditions).await?;
    saved(tx, actor, &id).await
}

#[utoipa::path(
    post, path = "/api/custom-tests/{ruleId}/versions", operation_id = "reviseCustomTest",
    tag = "custom_rules",
    params(("ruleId" = String, Path, description = "The custom test's identifier")),
    request_body = ReviseCustomTest,
    responses(
        (status = 200, description = "A new version of the test, judged against the data collected last and recorded in Activity. Earlier results keep the version that produced them. Repeating the request ID with the same request returns the test", body = SavedCustomRule),
        (status = 400, description = "Invalid text, version or request ID, another source, or conditions the source cannot answer", body = ApiError),
        (status = 403, description = "Request origin is not allowed", body = ApiError),
        (status = 404, description = "Unknown test or control, the source is not connected or was never collected, or unavailable in the public demo", body = ApiError),
        (status = 409, description = "custom_rule_retired: the test is retired; revision_changed: the test has a newer version than the one edited; custom_rule_unchanged: the definition is the current one; request_id_reused: the request ID was used for a different request", body = ApiError),
        (status = 500, description = "The test could not be changed", body = ApiError)
    )
)]
pub async fn revise(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<String>, PathRejection>,
    payload: Result<Json<ReviseCustomTest>, JsonRejection>,
) -> Result<Json<SavedCustomRule>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let rule_id = rule_path(path)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    if !valid_id(&input.request_id) || input.version < 1 {
        return Err(invalid());
    }
    let conditions = with_list_names(&mut tx, &actor.workspace_id, input.conditions).await?;
    let definition = Definition::validate(
        &input.title,
        input.description.as_deref(),
        conditions,
        &input.control_ids,
    )?;
    let locked = lock_rule(&mut tx, &actor.workspace_id, &rule_id).await?;
    let stored = locked.conditions.ok_or_else(not_found)?;
    let earlier = sqlx::query_scalar::<_, bool>(
        "SELECT COALESCE(title = $5 AND description = $6 AND conditions = $7 AND control_ids = $8
                         AND version = $9 + 1, FALSE)
         FROM custom_rule_versions
         WHERE workspace_id = $1 AND rule_id = $2 AND recorded_by_member_id = $3
           AND request_id = $4",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .bind(&definition.title)
    .bind(&definition.description)
    .bind(DbJson(&definition.conditions))
    .bind(&definition.control_ids)
    .bind(input.version)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    match earlier {
        Some(true) => return saved(tx, actor, &rule_id).await,
        Some(false) => return Err(conflict(ErrorCode::RequestIdReused)),
        None => {}
    }
    if locked.retired {
        return Err(conflict(ErrorCode::CustomRuleRetired));
    }
    if input.version != locked.version {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if stored.place() != definition.conditions.place() {
        return Err(invalid());
    }
    let unchanged = sqlx::query_scalar::<_, bool>(
        "SELECT title = $3 AND description = $4 AND conditions = $5 AND control_ids = $6
         FROM custom_rules WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&definition.title)
    .bind(&definition.description)
    .bind(DbJson(&definition.conditions))
    .bind(&definition.control_ids)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if unchanged {
        return Err(conflict(ErrorCode::CustomRuleUnchanged));
    }
    definition
        .require_controls(&mut tx, &actor.workspace_id)
        .await?;
    sqlx::query(
        "WITH current AS (
             UPDATE custom_rules
             SET title = $3, description = $4, passes_when = $5, fails_when = $6, conditions = $7,
                 control_ids = $8, version = version + 1
             WHERE workspace_id = $1 AND id = $2
             RETURNING workspace_id, id, version, title, description, passes_when, fails_when,
                       cadence_hours, conditions, control_ids
         )
         INSERT INTO custom_rule_versions (workspace_id, rule_id, version, title, description,
                                           passes_when, fails_when, cadence_hours, conditions,
                                           control_ids, recorded_by_member_id, request_id)
         SELECT current.*, $9, $10 FROM current",
    )
    .bind(&actor.workspace_id)
    .bind(&rule_id)
    .bind(&definition.title)
    .bind(&definition.description)
    .bind(&definition.passes_when)
    .bind(&definition.fails_when)
    .bind(DbJson(&definition.conditions))
    .bind(&definition.control_ids)
    .bind(&actor.member_id)
    .bind(&input.request_id)
    .execute(&mut *tx)
    .await
    .map_err(database_input)?;
    rule_event(&mut tx, &actor, "custom_rule_revised", &rule_id).await?;
    judge_new_version(
        &mut tx,
        &actor.workspace_id,
        &rule_id,
        &definition.conditions,
    )
    .await?;
    saved(tx, actor, &rule_id).await
}
