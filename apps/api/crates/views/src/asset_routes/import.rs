//! Importing systems no connector lists from a CSV file: a preview, then the write the member
//! confirmed.

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use open_compliance_controls::register_import::{
    self as shared, ApplyRegisterImport, Begin, Column, Format, FoundBy, ImportIssueCode,
    KnownName, OWNER, Plan, Register, RegisterImportFile, RegisterImportPreview,
    RegisterImportResult, RowReader, name_key,
};
use sqlx::PgConnection;

use super::{
    DESCRIPTION_MAX, MAX_TAG_LENGTH, MAX_TAGS, NAME_MAX, NewSystem, OPENAPI_TAG, decisions, insert,
};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    errors,
    route_guard::ANY_INTERNAL_MEMBER,
};

const NAME: &str = "name";
const DESCRIPTION: &str = "description";
const SCOPE: &str = "scope";
const TAGS: &str = "tags";
const REVIEW: &str = "next_review_on";

const FORMAT: Format = Format {
    columns: &[
        Column {
            key: NAME,
            aliases: &["asset", "asset_name", "system"],
            required: true,
        },
        Column {
            key: DESCRIPTION,
            aliases: &["details"],
            required: false,
        },
        Column {
            key: OWNER,
            aliases: &["asset_owner", "owner_email"],
            required: false,
        },
        Column {
            key: SCOPE,
            aliases: &["scope_entry"],
            required: false,
        },
        Column {
            key: TAGS,
            aliases: &["classification"],
            required: false,
        },
        Column {
            key: REVIEW,
            aliases: &["next_review", "review_due_on", "review_date"],
            required: false,
        },
    ],
    name: NAME,
    name_max: NAME_MAX,
    found_by: FoundBy::Name,
    owner_required: false,
    owners: ANY_INTERNAL_MEMBER,
};

/// Reads one row; `scopes` holds the active scope entries by name, `None` where two share one.
fn read(
    row: &mut RowReader<'_>,
    owner: Option<&str>,
    scopes: &HashMap<String, Option<i64>>,
    default_review: NaiveDate,
) -> Option<NewSystem> {
    let name = row.cell(NAME).map(str::to_owned);
    let description = row.optional_text(DESCRIPTION, DESCRIPTION_MAX);
    let mut scope_entry = None;
    if let Some(scope) = row.cell(SCOPE) {
        match scopes.get(&name_key(scope)) {
            Some(Some(id)) => scope_entry = Some(*id),
            Some(None) => row.refuse(ImportIssueCode::Ambiguous, SCOPE),
            None => row.refuse(ImportIssueCode::Unknown, SCOPE),
        }
    }
    let mut tags: Vec<String> = Vec::new();
    for tag in row.list(TAGS, MAX_TAGS) {
        // Lowercase can be longer, so it is measured as it will be stored.
        let stored = tag.to_lowercase();
        if stored.chars().count() > MAX_TAG_LENGTH {
            row.refuse_over(ImportIssueCode::TooLong, TAGS, MAX_TAG_LENGTH);
        } else if tag.chars().any(char::is_control) {
            row.refuse_value(ImportIssueCode::InvalidCharacters, TAGS, tag);
        } else {
            tags.push(stored);
        }
    }
    tags.sort_unstable();
    tags.dedup();
    let review_due_on = row.optional_date(REVIEW).unwrap_or(default_review);
    Some(NewSystem {
        name: name?,
        description,
        owner_member_id: owner.map(str::to_owned),
        scope_entry,
        classification: tags,
        review_due_on,
    })
}

async fn plan(
    connection: &mut PgConnection,
    member: &Member,
    file: &RegisterImportFile,
) -> Result<Plan<NewSystem>, AppError> {
    let default_review = file.default_review_due_on.ok_or_else(errors::invalid)?;
    // What a connector lists counts too: a system typed again beside it would be listed twice.
    let known = sqlx::query_as::<_, KnownName>(
        "SELECT id, name AS known_as, name FROM assets
         WHERE workspace_id = $1 ORDER BY state <> 'active', id",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut scopes = HashMap::new();
    for (id, name) in sqlx::query_as::<_, (i64, String)>(
        "SELECT id, name FROM program_scope_current_entries
         WHERE workspace_id = $1 AND program_scope_entry_active(workspace_id, id)",
    )
    .bind(&member.workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    {
        scopes
            .entry(name_key(&name))
            .and_modify(|found| *found = None)
            .or_insert(Some(id));
    }
    shared::plan(
        connection,
        member,
        file,
        &FORMAT,
        known,
        |row: &mut RowReader<'_>, owner: Option<&str>| read(row, owner, &scopes, default_review),
    )
    .await
}

#[utoipa::path(
    post,
    path = "/api/assets/import/preview",
    operation_id = "previewAssetImport",
    tag = OPENAPI_TAG,
    request_body = RegisterImportFile,
    responses(
        (status = 200, description = "What importing the file would do, row by row, or why it cannot be read; nothing is saved", body = RegisterImportPreview),
        (status = 400, description = "Malformed request, or no default review date", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access, the session binding or request origin was refused", body = ApiError),
        (status = 404, description = "Workspace or default owner unavailable in this scope", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RegisterImportFile>, JsonRejection>,
) -> Result<Json<RegisterImportPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(file) = payload.map_err(|_| errors::invalid())?;
    let plan = plan(&mut tx, &member, &file).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(plan.preview(member)))
}

#[utoipa::path(
    post,
    path = "/api/assets/import/apply",
    operation_id = "applyAssetImport",
    tag = OPENAPI_TAG,
    request_body = ApplyRegisterImport,
    responses(
        (status = 200, description = "Every new row of the confirmed preview added as a manual system; no existing asset is changed. A retry adds nothing and answers the same", body = RegisterImportResult),
        (status = 400, description = "Malformed request, or no default review date", body = ApiError),
        (status = 401, description = "A session is required", body = ApiError),
        (status = 403, description = "Program management or administrator access, the session binding or request origin was refused", body = ApiError),
        (status = 404, description = "Workspace, default owner or a scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "The import would no longer do what was previewed (import_preview_changed), or the request ID imported another file", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError)
    )
)]
pub async fn apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApplyRegisterImport>, JsonRejection>,
) -> Result<Json<RegisterImportResult>, AppError> {
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| errors::invalid())?;
    let created = match shared::begin(&mut tx, &member, Register::Assets, &input).await? {
        Begin::Done(created) => created,
        Begin::Write(ids) => {
            let new = plan(&mut tx, &member, &input.file)
                .await?
                .confirmed(&input)?;
            let mut held = HashSet::new();
            for record in &new {
                let system = &record.draft;
                // Holds each owner and scope entry the file names, once, until the import ends.
                if held.insert((&system.owner_member_id, system.scope_entry)) {
                    decisions(
                        &mut tx,
                        &member.workspace_id,
                        system.owner_member_id.as_deref(),
                        system.scope_entry.map(|id| id.to_string()).as_deref(),
                    )
                    .await?;
                }
                insert(&mut tx, &member, system, &ids.of_line(record.line)).await?;
            }
            new.len()
        }
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RegisterImportResult {
        access: member,
        created,
    }))
}
