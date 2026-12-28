use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{Applicability, ControlQuery, PAGE_SIZE};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, forbidden, invalid, invalid_code, not_found, unprocessable},
    limits,
    people::{NamesPeople, PersonRef, person_sql},
    valid_id,
    validation::{positive_id, text},
};

pub mod export;

/// Separate statement-authored revisions from client request IDs, which cannot contain a colon.
const STATEMENT_REVISION_REQUEST_PREFIX: &str = "statement:";
pub const RATIONALE_MAX: usize = 1000;
pub const MAX_STATEMENT_RECEIPT_LINKS: i64 = 1000;
pub(crate) const MAX_CITATIONS_PER_ENTRY: i64 = 30;
/// The columns of a statement header, with `$author` as its author by name.
macro_rules! header_fields {
    ($author:expr) => {
        concat!("statement.id::text AS id, statement.title, statement.created_at, statement.created_by_member_id, ",
            $author, " AS created_by,
            (SELECT count(*)::integer FROM applicability_statement_entries entry
             WHERE (entry.workspace_id,entry.statement_id)=(statement.workspace_id,statement.id)) AS entry_count")
    };
}
const HEADER_FIELDS: &str = header_fields!(person_sql!(
    "statement.workspace_id",
    "statement.created_by_member_id"
));
/// The export keeps its format and names the author by member ID only.
const EXPORT_HEADER_FIELDS: &str = header_fields!("NULL::jsonb");
const ENTRY_INPUT: &str = "jsonb_to_recordset($3::jsonb) AS authored(
    control_id bigint, control_revision integer, rationale text, implementation_status statement_implementation_status)";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(
    type_name = "statement_implementation_status",
    rename_all = "snake_case"
)]
pub enum ImplementationStatus {
    NotImplemented,
    InProgress,
    Implemented,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApplicabilityEntryInput {
    control_id: String,
    #[schema(minimum = 1)]
    control_revision: i32,
    /// Optional statement rationale, up to 1,000 characters after trimming.
    rationale: Option<String>,
    implementation_status: Option<ImplementationStatus>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StatementApplicabilityChange {
    control_id: String,
    #[schema(minimum = 1)]
    expected_revision: i32,
    applicability: Applicability,
    applicability_rationale: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateApplicabilityStatement {
    workspace_id: String,
    member_id: String,
    #[schema(min_length = 1, max_length = 64, pattern = "^[a-z0-9_-]+$")]
    request_id: String,
    /// Statement title, up to 160 characters after trimming.
    #[schema(max_length = 160)]
    title: String,
    /// Explicit selection of one revision per control.
    #[schema(min_items = 1)]
    entries: Vec<ApplicabilityEntryInput>,
    /// Selected controls to revise atomically. Each entry pins the expected revision on input
    /// and the newly written revision in the saved statement.
    #[serde(default)]
    applicability_changes: Vec<StatementApplicabilityChange>,
}

#[derive(FromRow, PartialEq, Serialize)]
struct AuthoredEntry {
    control_id: i64,
    control_revision: i32,
    rationale: Option<String>,
    implementation_status: Option<ImplementationStatus>,
}

impl TryFrom<ApplicabilityEntryInput> for AuthoredEntry {
    type Error = AppError;

    fn try_from(input: ApplicabilityEntryInput) -> Result<Self, Self::Error> {
        if input.control_revision < 1 {
            return Err(invalid());
        }
        Ok(Self {
            control_id: positive_id(&input.control_id)?,
            control_revision: input.control_revision,
            rationale: input
                .rationale
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| text(value, RATIONALE_MAX))
                .transpose()?,
            implementation_status: input.implementation_status,
        })
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatementHeader {
    id: String,
    title: String,
    created_at: DateTime<Utc>,
    created_by_member_id: String,
    /// The author by display name; left out of the statement export, which keeps its format.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[sqlx(json(nullable))]
    created_by: Option<PersonRef>,
    entry_count: i32,
}

impl NamesPeople for StatementHeader {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.created_by.iter_mut().collect()
    }
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct StatementFrameworkCitation {
    id: String,
    framework: super::framework_references::Framework,
    edition: String,
    reference_code: String,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct StatementEntry {
    /// Absent when this historical entry predates citation snapshots.
    #[sqlx(json(nullable))]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Vec<StatementFrameworkCitation>, required = false, max_items = 30)]
    framework_citations: Option<Vec<StatementFrameworkCitation>>,
    control_id: String,
    control_revision: i32,
    control_title: String,
    control_scope: String,
    applicability: Applicability,
    #[schema(required = true)]
    control_applicability_rationale: Option<String>,
    #[schema(required = true)]
    rationale: Option<String>,
    #[schema(required = true)]
    implementation_status: Option<ImplementationStatus>,
}

#[derive(Serialize, ToSchema)]
pub struct StatementResponse {
    access: Member,
    statement: StatementHeader,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatementPage {
    access: Member,
    statements: Vec<StatementHeader>,
    #[schema(required = true)]
    next_before: Option<String>,
}

/// Where every pinned control of a statement stood when it was recorded, whichever page of them is read.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct StatementStanding {
    excluded: i32,
    implemented: i32,
    in_progress: i32,
    not_implemented: i32,
    /// Applicable controls recorded without an implementation status.
    not_recorded: i32,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct StatementDetail {
    access: Member,
    statement: StatementHeader,
    standing: StatementStanding,
    entries: Vec<StatementEntry>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/program/applicability-statements", operation_id = "listApplicabilityStatements",
    params(("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 workspace statement headers, newest first", body = StatementPage),
        (status = 400, description = "Invalid page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Statements unavailable for this role", body = ApiError),
        (status = 500, description = "Statements could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<StatementPage>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut statements = sqlx::query_as::<_, StatementHeader>(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_FIELDS} FROM program_applicability_statements statement
         WHERE statement.workspace_id=$1 AND ($2::bigint IS NULL OR statement.id < $2)
         ORDER BY statement.id DESC LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if statements.len() > PAGE_SIZE {
        statements.truncate(PAGE_SIZE);
        statements.last().map(|statement| statement.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(StatementPage {
        access: member,
        statements,
        next_before,
    }))
}

#[utoipa::path(
    get, path = "/api/program/applicability-statements/{id}", operation_id = "getApplicabilityStatement",
    params(
        ("id" = String, Path, description = "Statement ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding entry page")
    ),
    responses(
        (status = 200, description = "Statement header and up to 30 pinned controls, ordered by descending control ID", body = StatementDetail),
        (status = 400, description = "Invalid statement ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Statement unavailable in this scope", body = ApiError),
        (status = 500, description = "Statement could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<StatementDetail>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let statement = read_header(&mut tx, &member, id, true).await?;
    let detail = read_page(&mut tx, member, id, statement, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

pub async fn read_page(
    connection: &mut PgConnection,
    member: Member,
    id: i64,
    statement: StatementHeader,
    before: Option<i64>,
) -> Result<StatementDetail, AppError> {
    let standing = read_standing(connection, &member, id).await?;
    let mut entries = read_entries(connection, &member, id, before, (PAGE_SIZE + 1) as i64).await?;
    let next_before = if entries.len() > PAGE_SIZE {
        entries.truncate(PAGE_SIZE);
        entries.last().map(|entry| entry.control_id.clone())
    } else {
        None
    };
    Ok(StatementDetail {
        access: member,
        statement,
        standing,
        entries,
        next_before,
    })
}

#[utoipa::path(
    post, path = "/api/program/applicability-statements", operation_id = "createApplicabilityStatement",
    request_body = CreateApplicabilityStatement,
    responses(
        (status = 200, description = "Original statement for an identical request by this operator", body = StatementResponse),
        (status = 201, description = "Statement created from explicitly selected control revisions", body = StatementResponse),
        (status = 400, description = "Invalid statement, missing entries or repeated control", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Statement creation or a selected control revision unavailable in this scope", body = ApiError),
        (status = 409, description = "Stale or unchanged control revision, revision limit reached or request ID reused", body = ApiError),
        (status = 413, description = "Statement request exceeds 3 MiB", body = ApiError),
        (status = 422, description = "A selected revision exceeds 30 framework citations or the statement exceeds 1,000 linked receipts", body = ApiError),
        (status = 500, description = "Statement could not be recorded", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateApplicabilityStatement>, JsonRejection>,
) -> Result<(StatusCode, Json<StatementResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            AppError::payload_too_large(ErrorCode::ApplicabilityStatementTooLarge)
        } else {
            invalid()
        }
    })?;
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }
    let title = text(&input.title, limits::TITLE_MAX)?;
    if input.entries.is_empty() {
        return Err(invalid_code(ErrorCode::StatementEntriesRequired));
    }
    let mut entries = input
        .entries
        .into_iter()
        .map(AuthoredEntry::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    entries.sort_unstable_by_key(|entry| entry.control_id);
    if entries
        .windows(2)
        .any(|pair| pair[0].control_id == pair[1].control_id)
    {
        return Err(invalid_code(ErrorCode::DuplicateControl));
    }

    let mut changes = BTreeMap::new();
    for mut change in input.applicability_changes {
        let id = positive_id(&change.control_id)?;
        let index = entries
            .binary_search_by_key(&id, |entry| entry.control_id)
            .map_err(|_| invalid())?;
        if entries[index].control_revision != change.expected_revision {
            return Err(conflict(ErrorCode::RevisionChanged));
        }
        change.applicability_rationale = change
            .applicability_rationale
            .as_deref()
            .filter(|reason| !reason.trim().is_empty())
            .map(|reason| text(reason, limits::TEXT_MAX))
            .transpose()?;
        if changes.insert(id, change).is_some() {
            return Err(invalid_code(ErrorCode::DuplicateControl));
        }
    }

    let (status, statement) = if let Some(existing) =
        by_request(&mut tx, &member, &input.request_id).await?
    {
        (StatusCode::OK, existing)
    } else {
        // Lock affected rows in ID order before taking any shared locks or reading heads.
        for &id in changes.keys() {
            super::revisions::require_control(&mut tx, &member, id, true).await?;
            super::revisions::require_own_control(&mut tx, &member, id).await?;
        }
        let control_ids: Vec<i64> = entries.iter().map(|entry| entry.control_id).collect();
        let control_revisions: Vec<i32> =
            entries.iter().map(|entry| entry.control_revision).collect();
        let available = sqlx::query_scalar::<_, i64>(
            "SELECT control.id FROM unnest($2::bigint[],$3::integer[]) AS authored(id,revision)
             JOIN program_controls control ON control.workspace_id=$1 AND control.id=authored.id
             WHERE authored.revision=1 OR EXISTS (
                SELECT 1 FROM program_control_revisions revision
                WHERE (revision.workspace_id,revision.control_id,revision.revision)=(control.workspace_id,control.id,authored.revision)
             ) ORDER BY control.id FOR KEY SHARE OF control",
        )
        .bind(&member.workspace_id)
        .bind(&control_ids)
        .bind(&control_revisions)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if available != control_ids {
            return Err(not_found());
        }
        let created = sqlx::query_scalar::<_, i64>(
            "INSERT INTO program_applicability_statements (workspace_id,title,created_by_member_id,request_id)
             VALUES ($1,$2,$3,$4) ON CONFLICT (workspace_id,created_by_member_id,request_id) DO NOTHING RETURNING id",
        )
        .bind(&member.workspace_id)
        .bind(&title)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let status = if let Some(id) = created {
            for entry in &mut entries {
                let Some(change) = changes.get(&entry.control_id) else {
                    continue;
                };
                let head =
                    super::revisions::current_head(&mut tx, &member, entry.control_id).await?;
                let mut definition = head.definition.clone();
                definition.applicability = change.applicability;
                definition
                    .applicability_rationale
                    .clone_from(&change.applicability_rationale);
                definition.normalize()?;
                super::revisions::append_locked(
                    &mut tx,
                    &member,
                    entry.control_id,
                    head,
                    change.expected_revision,
                    &definition,
                    &format!("{STATEMENT_REVISION_REQUEST_PREFIX}{id}"),
                )
                .await?;
                entry.control_revision += 1;
            }
            let inserted = sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO applicability_statement_entries (workspace_id,statement_id,control_id,control_revision,rationale,implementation_status,framework_citations)
                 SELECT $1,$2,authored.control_id,authored.control_revision,authored.rationale,authored.implementation_status,
                        COALESCE(captured.citations,'[]'::jsonb)
                 FROM {ENTRY_INPUT}
                 CROSS JOIN LATERAL (
                     SELECT jsonb_agg(jsonb_build_object('id',ref.id::text,'framework',ref.framework,
                                  'edition',ref.edition,'referenceCode',ref.reference_code) ORDER BY ref.id) AS citations,
                            count(*) AS total
                     FROM (
                         WITH legacy AS (
                             SELECT id, framework, edition, reference_code
                             FROM control_framework_references
                             WHERE workspace_id=$1 AND control_id=authored.control_id
                               AND control_revision=authored.control_revision
                         ),
                         legacy_max AS (
                             SELECT COALESCE(max(id), 0::bigint) AS max_id FROM legacy
                         ),
                         pack_mapped AS (
                             SELECT resolved.framework,
                                    resolved.edition,
                                    resolved.reference_code,
                                    min(resolved.mapping_id) AS first_mapping_id
                             FROM (
                                 SELECT m.id AS mapping_id,
                                        COALESCE(
                                            p.legacy_framework,
                                            CASE lower(p.framework)
                                                WHEN 'iso-iec-27001' THEN 'iso27001'::control_framework
                                                WHEN 'iso27001' THEN 'iso27001'::control_framework
                                                WHEN 'aicpa-soc2-security' THEN 'soc2'::control_framework
                                                WHEN 'soc2' THEN 'soc2'::control_framework
                                                WHEN 'nist-csf' THEN 'nist_csf'::control_framework
                                                WHEN 'cis-controls' THEN 'cis_controls'::control_framework
                                            END
                                        ) AS framework,
                                        lower(p.edition) AS edition,
                                        upper(r.identifier) AS reference_code
                                 FROM framework_requirement_mappings m
                                 JOIN framework_pack_requirements r
                                   ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
                                 JOIN framework_packs p
                                   ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
                                 WHERE m.workspace_id = $1
                                   AND m.control_id = authored.control_id
                                   AND m.unmapped_at IS NULL
                                   AND NOT p.superseded
                                   AND COALESCE(
                                       (SELECT a.active FROM framework_pack_activations a
                                        WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                                        ORDER BY a.id DESC LIMIT 1),
                                       false
                                   )
                             ) resolved
                             WHERE resolved.framework IS NOT NULL
                               AND length(resolved.edition) BETWEEN 1 AND 32
                               AND length(resolved.reference_code) BETWEEN 1 AND 64
                               AND resolved.edition ~ '^[A-Za-z0-9]+([._-][A-Za-z0-9]+)*$'
                               AND resolved.reference_code ~ '^[A-Za-z0-9]+([._-][A-Za-z0-9]+)*$'
                               AND NOT EXISTS (
                                   SELECT 1 FROM legacy
                                   WHERE legacy.framework = resolved.framework
                                     AND lower(legacy.edition) = resolved.edition
                                     AND upper(legacy.reference_code) = resolved.reference_code
                               )
                             GROUP BY resolved.framework, resolved.edition, resolved.reference_code
                         ),
                         combined AS (
                             SELECT id, framework, edition, reference_code FROM legacy
                             UNION ALL
                             SELECT legacy_max.max_id + row_number() OVER (ORDER BY pack_mapped.first_mapping_id) AS id,
                                    pack_mapped.framework,
                                    pack_mapped.edition,
                                    pack_mapped.reference_code
                             FROM pack_mapped
                             CROSS JOIN legacy_max
                         )
                         SELECT id, framework, edition, reference_code
                         FROM combined
                         ORDER BY id
                         LIMIT $4
                     ) ref
                 ) captured WHERE captured.total < $4"
            )))
            .bind(&member.workspace_id)
            .bind(id)
            .bind(DbJson(&entries))
            .bind(MAX_CITATIONS_PER_ENTRY + 1)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            if inserted.rows_affected() != entries.len() as u64 {
                return Err(unprocessable(ErrorCode::StatementTooManyFrameworkCitations));
            }
            let captured = sqlx::query(
                "INSERT INTO applicability_statement_receipt_links
                    (workspace_id,statement_id,control_id,link_id,check_id,evidence_revision_digest)
                 SELECT entry.workspace_id,entry.statement_id,entry.control_id,link.id,link.check_id,link.evidence_revision_digest
                 FROM applicability_statement_entries entry
                 JOIN control_evidence_links link USING (workspace_id,control_id,control_revision)
                 WHERE entry.workspace_id=$1 AND entry.statement_id=$2 AND link.removed_at IS NULL LIMIT $3",
            )
            .bind(&member.workspace_id)
            .bind(id)
            .bind(MAX_STATEMENT_RECEIPT_LINKS + 1)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_input)?;
            if captured.rows_affected() > MAX_STATEMENT_RECEIPT_LINKS as u64 {
                return Err(unprocessable(ErrorCode::StatementTooManyReceiptLinks));
            }
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        let statement = by_request(&mut tx, &member, &input.request_id)
            .await?
            .ok_or_else(|| errors::database_unavailable(sqlx::Error::RowNotFound))?;
        (status, statement)
    };
    if status == StatusCode::OK {
        // A colon cannot occur in client request IDs. Compare the immutable revisions written
        // by this statement even if another edit has advanced a control since the first save.
        let revisions = sqlx::query_as::<_, (i64, i32, DbJson<super::ControlDefinition>)>(
            "SELECT r.control_id, r.revision, r.definition FROM applicability_statement_entries e
             JOIN program_control_revisions r ON (r.workspace_id,r.control_id,r.revision)
                = (e.workspace_id,e.control_id,e.control_revision)
             WHERE e.workspace_id=$1 AND e.statement_id=$2 AND r.request_id=$3",
        )
        .bind(&member.workspace_id)
        .bind(positive_id(&statement.id)?)
        .bind(format!(
            "{STATEMENT_REVISION_REQUEST_PREFIX}{}",
            statement.id
        ))
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if revisions.len() != changes.len() {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        for (id, revision, DbJson(definition)) in revisions {
            let change = changes
                .get(&id)
                .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;
            if revision - 1 != change.expected_revision
                || definition.applicability != change.applicability
                || definition.applicability_rationale != change.applicability_rationale
            {
                return Err(conflict(ErrorCode::RequestIdReused));
            }
            let index = entries
                .binary_search_by_key(&id, |entry| entry.control_id)
                .map_err(|_| invalid())?;
            entries[index].control_revision = revision;
        }
        let saved = sqlx::query_as::<_, AuthoredEntry>(
            "SELECT control_id,control_revision,rationale,implementation_status FROM applicability_statement_entries
             WHERE workspace_id=$1 AND statement_id=$2 ORDER BY control_id",
        )
        .bind(&member.workspace_id)
        .bind(positive_id(&statement.id)?)
        .fetch_all(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if statement.title != title || saved != entries {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
    }
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(StatementResponse {
            access: member,
            statement,
        }),
    ))
}

pub async fn read_header(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    with_author: bool,
) -> Result<StatementHeader, AppError> {
    let fields = if with_author {
        HEADER_FIELDS
    } else {
        EXPORT_HEADER_FIELDS
    };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {fields} FROM program_applicability_statements statement
         WHERE statement.workspace_id=$1 AND statement.id=$2"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

async fn read_standing(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<StatementStanding, AppError> {
    sqlx::query_as::<_, StatementStanding>(
        "SELECT count(*) FILTER (WHERE pinned.applicability='excluded')::integer AS excluded,
             count(*) FILTER (WHERE pinned.applicability='applicable' AND pinned.implementation_status='implemented')::integer AS implemented,
             count(*) FILTER (WHERE pinned.applicability='applicable' AND pinned.implementation_status='in_progress')::integer AS in_progress,
             count(*) FILTER (WHERE pinned.applicability='applicable' AND pinned.implementation_status='not_implemented')::integer AS not_implemented,
             count(*) FILTER (WHERE pinned.applicability='applicable' AND pinned.implementation_status IS NULL)::integer AS not_recorded
         FROM (
             SELECT entry.implementation_status,
                 CASE WHEN entry.control_revision=1 THEN control.applicability
                      ELSE (revision.definition->>'applicability')::control_applicability END AS applicability
             FROM applicability_statement_entries entry
             JOIN program_controls control ON (control.workspace_id,control.id)=(entry.workspace_id,entry.control_id)
             LEFT JOIN program_control_revisions revision
               ON (revision.workspace_id,revision.control_id,revision.revision)=(entry.workspace_id,entry.control_id,entry.control_revision)
             WHERE entry.workspace_id=$1 AND entry.statement_id=$2
         ) pinned",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn read_entries(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    before: Option<i64>,
    limit: i64,
) -> Result<Vec<StatementEntry>, AppError> {
    sqlx::query_as::<_, StatementEntry>(
        "SELECT entry.control_id::text AS control_id, entry.control_revision, entry.framework_citations, entry.rationale, entry.implementation_status,
             CASE WHEN entry.control_revision=1 THEN control.title ELSE revision.definition->>'title' END AS control_title,
             CASE WHEN entry.control_revision=1 THEN control.scope ELSE revision.definition->>'scope' END AS control_scope,
             CASE WHEN entry.control_revision=1 THEN control.applicability
                  ELSE (revision.definition->>'applicability')::control_applicability END AS applicability,
             CASE WHEN entry.control_revision=1 THEN control.applicability_rationale
                  ELSE revision.definition->>'applicabilityRationale' END AS control_applicability_rationale
         FROM applicability_statement_entries entry
         JOIN program_controls control ON (control.workspace_id,control.id)=(entry.workspace_id,entry.control_id)
         LEFT JOIN program_control_revisions revision
           ON (revision.workspace_id,revision.control_id,revision.revision)=(entry.workspace_id,entry.control_id,entry.control_revision)
         WHERE entry.workspace_id=$1 AND entry.statement_id=$2 AND ($3::bigint IS NULL OR entry.control_id < $3)
         ORDER BY entry.control_id DESC LIMIT $4",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind(limit)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

async fn by_request(
    connection: &mut PgConnection,
    member: &Member,
    request_id: &str,
) -> Result<Option<StatementHeader>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_FIELDS} FROM program_applicability_statements statement
         WHERE statement.workspace_id=$1 AND statement.created_by_member_id=$2 AND statement.request_id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}
