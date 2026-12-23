//! Importing people from a CSV file: a preview, then the write the member confirmed. A person is
//! found by their work email and never by their name, which two people can share.

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use chrono::NaiveDate;
use open_compliance_connectors::people_source::{self, Standing};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::distribution;
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, invalid},
    limits::TITLE_MAX,
    register_import::{
        self as shared, ApplyRegisterImport, Column, Format, FoundBy, ImportIssueCode, KnownName,
        Plan, RegisterImportFile, RegisterImportPreview, RegisterImportResult, RowReader, name_key,
    },
    route_guard::ANY_INTERNAL_MEMBER,
};

const NAME: &str = "name";
const EMAIL: &str = "email";
const DEPARTMENT: &str = "department";
const JOINED_ON: &str = "joined_on";

/// The kind of request a person added by hand is kept under. An import adds people too.
const REQUEST_KIND: &str = "create_person";

const FORMAT: Format = Format {
    columns: &[
        Column {
            key: NAME,
            aliases: &["full_name", "display_name", "person", "employee"],
            required: true,
        },
        Column {
            key: EMAIL,
            aliases: &["work_email", "email_address", "e_mail"],
            required: true,
        },
        Column {
            key: DEPARTMENT,
            aliases: &["team"],
            required: false,
        },
        Column {
            key: JOINED_ON,
            aliases: &["joined", "start_date", "hire_date"],
            required: false,
        },
    ],
    name: NAME,
    name_max: TITLE_MAX,
    found_by: FoundBy::Email(EMAIL),
    owner_required: false,
    owners: ANY_INTERNAL_MEMBER,
};

struct Draft {
    name: String,
    email: String,
    department: Option<String>,
    /// The day of the import when the row has none, as for a person added by hand.
    joined_on: Option<NaiveDate>,
}

/// What an earlier answer to the same request said.
#[derive(Deserialize, Serialize)]
struct SavedImport {
    created: usize,
}

/// An address the directory knows, and whose it is.
#[derive(sqlx::FromRow)]
struct KnownPerson {
    id: Option<i64>,
    name: String,
    email: Option<String>,
    active: bool,
}

/// Everyone in the directory, under each address they have, and the team members who have no
/// record in it yet.
async fn known_people(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<KnownPerson>, AppError> {
    sqlx::query_as(
        "SELECT person.id, person.display_name AS name, address.email, person.active
         FROM policy_directory_people person
         LEFT JOIN workspace_member_profiles profile USING (workspace_id, member_id)
         CROSS JOIN LATERAL (
             SELECT person.email
             UNION
             SELECT profile.contact_email WHERE profile.contact_email IS NOT NULL
         ) address
         WHERE person.workspace_id = $1
         UNION ALL
         SELECT NULL, COALESCE(NULLIF(btrim(profile.display_name), ''), member.member_id),
                profile.contact_email, true
         FROM workspace_members member
         LEFT JOIN workspace_member_profiles profile USING (workspace_id, member_id)
         WHERE member.workspace_id = $1
           AND NOT EXISTS (
               SELECT 1 FROM policy_directory_people person
               WHERE (person.workspace_id, person.member_id)
                     = (member.workspace_id, member.member_id)
           )
         ORDER BY id NULLS LAST, email, name",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// The addresses the chosen source of people lists without counting any of their accounts as
/// someone who works here. Whether they do is answered under the source, never by a file, also
/// while its provider is disconnected: the accounts and answers it holds still stand.
async fn undecided_addresses(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<HashSet<String>, AppError> {
    let source = people_source::chosen(&mut *connection, workspace)
        .await
        .map_err(errors::database_unavailable)?;
    let Some(source) = source else {
        return Ok(HashSet::new());
    };
    let accounts = people_source::accounts(connection, workspace, source.provider())
        .await
        .map_err(errors::database_unavailable)?;
    let mut works_here: HashMap<String, bool> = HashMap::new();
    for account in &accounts {
        if let Some(email) = &account.email {
            *works_here.entry(name_key(email)).or_default() |=
                account.standing().0 == Standing::Person;
        }
    }
    Ok(works_here
        .into_iter()
        .filter_map(|(email, person)| (!person).then_some(email))
        .collect())
}

async fn plan(
    connection: &mut PgConnection,
    member: &Member,
    file: &RegisterImportFile,
) -> Result<Plan<Draft>, AppError> {
    let mut known = Vec::new();
    let mut names = HashSet::new();
    let mut left = HashSet::new();
    for person in known_people(connection, &member.workspace_id).await? {
        if person.active {
            names.insert(name_key(&person.name));
            if let Some(email) = person.email {
                known.push(KnownName {
                    id: person.id,
                    known_as: email,
                    name: person.name,
                });
            }
        } else if let Some(email) = person.email {
            left.insert(name_key(&email));
        }
    }
    let undecided = undecided_addresses(connection, &member.workspace_id).await?;
    // `plan` leaves out a row whose address someone who works here has before it looks at what is
    // wrong with the row, so an address that was handed on finds the person who has it now.
    shared::plan(connection, member, file, &FORMAT, known, |row, _| {
        read(row, &names, &left, &undecided)
    })
    .await
}

fn read(
    row: &mut RowReader<'_>,
    names: &HashSet<String>,
    left: &HashSet<String>,
    undecided: &HashSet<String>,
) -> Option<Draft> {
    let name = row.cell(NAME).map(str::to_owned);
    let email = row.cell(EMAIL).map(str::to_owned);
    if let Some(address) = email.as_deref().map(name_key) {
        if undecided.contains(&address) {
            row.refuse(ImportIssueCode::SourceDecides, EMAIL);
        } else if left.contains(&address) {
            row.refuse(ImportIssueCode::PersonLeft, EMAIL);
        }
    }
    if name
        .as_deref()
        .is_some_and(|name| names.contains(&name_key(name)))
    {
        row.note(ImportIssueCode::SameName, NAME);
    }
    let department = row.optional_line(DEPARTMENT, TITLE_MAX);
    let joined_on = row.optional_date(JOINED_ON);
    Some(Draft {
        name: name?,
        email: email?,
        department,
        joined_on,
    })
}

#[utoipa::path(
    post, path = "/api/program/policy-audience/people/import/preview", operation_id = "previewPeopleImport",
    request_body = RegisterImportFile,
    responses(
        (status = 200, description = "What importing the file would do, row by row, or why it cannot be read; nothing is saved", body = RegisterImportPreview),
        (status = 400, description = "Malformed request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The people directory could not be read", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RegisterImportFile>, JsonRejection>,
) -> Result<Json<RegisterImportPreview>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(file) = payload.map_err(|_| invalid())?;
    let plan = plan(&mut tx, &member, &file).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(plan.preview(member)))
}

#[utoipa::path(
    post, path = "/api/program/policy-audience/people/import/apply", operation_id = "applyPeopleImport",
    request_body = ApplyRegisterImport,
    responses(
        (status = 200, description = "Every new row of the confirmed preview added as someone who works here; nobody already in the directory is changed. A retry adds nothing and answers the same", body = RegisterImportResult),
        (status = 400, description = "Malformed request", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Workspace unavailable in this scope", body = ApiError),
        (status = 409, description = "The import would no longer do what was previewed (import_preview_changed), or the request ID imported another file", body = ApiError),
        (status = 413, description = "File larger than the configured import limit", body = ApiError),
        (status = 500, description = "The people could not be stored; none was added", body = ApiError)
    )
)]
pub async fn apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApplyRegisterImport>, JsonRejection>,
) -> Result<Json<RegisterImportResult>, AppError> {
    // The workspace's turn, so two imports never add the same person.
    let (mut tx, member) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let request = input.request(&member)?;
    let fingerprint =
        distribution::request_fingerprint("oc-policy-import-people-v1", &request.file_digest)?;
    let saved = distribution::check_idempotent_request_in_tx(
        &mut tx,
        &member.workspace_id,
        &member.member_id,
        REQUEST_KIND,
        &request.id,
        &fingerprint,
    )
    .await?;
    let created = if let Some(saved) = saved {
        serde_json::from_value::<SavedImport>(saved)
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?
            .created
    } else {
        // Held until the end, so a read of the source and the import never add the same person.
        sqlx::query("SELECT 1 FROM people_sources WHERE workspace_id = $1 FOR UPDATE")
            .bind(&member.workspace_id)
            .execute(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
        let new = plan(&mut tx, &member, &input.file)
            .await?
            .confirmed(&input)?;
        for record in &new {
            insert(&mut tx, &member.workspace_id, &record.draft).await?;
        }
        let answer = serde_json::to_value(SavedImport { created: new.len() })
            .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))?;
        distribution::save_idempotent_request_in_tx(
            &mut tx,
            &member.workspace_id,
            &member.member_id,
            REQUEST_KIND,
            &request.id,
            &fingerprint,
            &answer,
        )
        .await?;
        new.len()
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(RegisterImportResult {
        access: member,
        created,
    }))
}

async fn insert(
    connection: &mut PgConnection,
    workspace: &str,
    draft: &Draft,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO policy_directory_people
             (workspace_id, display_name, email, department, active, joined_on, joined_on_known)
         VALUES ($1, $2, $3, $4, true,
                 COALESCE($5::date, (statement_timestamp() AT TIME ZONE 'UTC')::date),
                 $5::date IS NOT NULL)",
    )
    .bind(workspace)
    .bind(&draft.name)
    .bind(&draft.email)
    .bind(&draft.department)
    .bind(draft.joined_on)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}
