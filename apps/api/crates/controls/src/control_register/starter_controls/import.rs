//! Importing an existing control list from CSV or JSON, all or nothing.

use std::{collections::HashMap, io};

use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::{Request, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use open_compliance_parsers::register_csv::{self, Column, FileProblem};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::{
    ActivePack, active_packs,
    adoption::{AdoptionResponse, by_request, read},
    create_control, definition,
    library::ReviewInterval,
    lock_workspace, map_and_cite_requirements, request_digest, require_owner, today,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    config::{invalid_setting, setting},
    control_register::{TEXT_MAX, TITLE_MAX, evidence_schedule::EvidenceSchedule, invalid, text},
    errors,
    framework_packs::{
        REQUIREMENT_IS_SECTION, WriteBinding,
        format::{PackProblem, ProblemCode, csv_rows},
    },
};

const FORMAT_VERSION: u32 = 1;
/// Setting for the largest control list import request, in bytes.
const BODY_LIMIT_SETTING: &str = "OPEN_COMPLIANCE_CONTROL_IMPORT_MAX_BYTES";
const CSV_HEADER: [&str; 5] = [
    "title",
    "objective",
    "scope",
    "review_interval",
    "requirements",
];

/// [`CSV_HEADER`] for a file whose header puts the columns in another order. Only the requirement
/// codes may be left out.
const COLUMNS: [Column; 5] = [
    column(CSV_HEADER[0], true),
    column(CSV_HEADER[1], true),
    column(CSV_HEADER[2], true),
    column(CSV_HEADER[3], true),
    column(CSV_HEADER[4], false),
];

const fn column(key: &'static str, required: bool) -> Column {
    Column {
        key,
        aliases: &[],
        required,
    }
}

/// The largest control list import request this server accepts, in bytes.
#[derive(Clone, Copy)]
pub struct ImportBodyLimit(usize);

pub(crate) fn configure() -> io::Result<Option<ImportBodyLimit>> {
    setting(BODY_LIMIT_SETTING)
        .map(|value| {
            value
                .parse::<usize>()
                .ok()
                .filter(|bytes| *bytes > 0)
                .map(ImportBodyLimit)
                .ok_or_else(|| {
                    invalid_setting(
                        BODY_LIMIT_SETTING,
                        "must be a whole number of bytes greater than zero",
                    )
                })
        })
        .transpose()
}

/// Refuses an import request larger than the configured limit before the handler reads it.
pub async fn limit_body(
    limit: Option<Extension<ImportBodyLimit>>,
    request: Request,
    next: Next,
) -> Response {
    let limit = limit.map_or(
        crate::limits::BODY_LIMIT_2M,
        |Extension(ImportBodyLimit(bytes))| bytes,
    );
    let (parts, body) = request.into_parts();
    match to_bytes(body, limit).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(_) => AppError::payload_too_large(ErrorCode::ImportTooLarge).into_response(),
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "format", rename_all = "snake_case")]
pub(crate) enum ControlListSource {
    /// `{"formatVersion":1,"controls":[{"title","objective","scope","reviewInterval","requirements":[...]}]}`.
    Json { content: String },
    /// Rows of title, objective, scope, review interval and requirement codes separated by
    /// semicolons, each trimmed, so a code may hold a space; an optional header row is skipped.
    /// A header row may also name these columns in another order and among others, as a downloaded
    /// control register does.
    Csv { content: String },
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportControls {
    #[serde(flatten)]
    binding: WriteBinding,
    /// Owner of every imported control.
    owner_member_id: String,
    #[serde(flatten)]
    source: ControlListSource,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ControlListFile {
    format_version: u32,
    controls: Vec<ControlRow>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ControlRow {
    title: String,
    objective: String,
    scope: String,
    review_interval: String,
    #[serde(default)]
    requirements: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct InvalidControlList {
    error: ErrorCode,
    /// Problems in file order; `line` is the CSV line or the 1-based control position in JSON.
    problems: Vec<PackProblem>,
}

/// Rows with the line each came from.
type NumberedRows = Vec<(usize, ControlRow)>;

impl ControlListSource {
    fn digest_input(&self) -> (&'static str, &str) {
        match self {
            Self::Json { content } => ("json", content),
            Self::Csv { content } => ("csv", content),
        }
    }

    fn rows(&self) -> Result<NumberedRows, Vec<PackProblem>> {
        match self {
            Self::Json { content } => {
                let file: ControlListFile = serde_json::from_str(content).map_err(|error| {
                    vec![PackProblem::new(
                        ProblemCode::MalformedFile,
                        Some(error.line()),
                        None,
                    )]
                })?;
                if file.format_version != FORMAT_VERSION {
                    return Err(vec![PackProblem::new(
                        ProblemCode::UnsupportedFormatVersion,
                        None,
                        None,
                    )]);
                }
                Ok(file
                    .controls
                    .into_iter()
                    .enumerate()
                    .map(|(index, row)| (index + 1, row))
                    .collect())
            }
            Self::Csv { content } => {
                if let Some(rows) = rows_by_header(content) {
                    return rows;
                }
                let (rows, mut problems) = csv_rows(content, &CSV_HEADER);
                let mut parsed = Vec::new();
                for (line, fields) in rows {
                    let fields: Vec<String> = match fields.len() {
                        4 => fields.into_iter().chain([String::new()]).collect(),
                        5 => fields,
                        _ => {
                            problems.push(PackProblem::new(
                                ProblemCode::MalformedRow,
                                Some(line),
                                None,
                            ));
                            continue;
                        }
                    };
                    let Ok([title, objective, scope, review_interval, requirements]) =
                        <[String; 5]>::try_from(fields)
                    else {
                        continue;
                    };
                    parsed.push((
                        line,
                        ControlRow {
                            title,
                            objective,
                            scope,
                            review_interval: review_interval.trim().to_owned(),
                            requirements: requirement_codes(&requirements),
                        },
                    ));
                }
                if problems.is_empty() {
                    Ok(parsed)
                } else {
                    Err(problems)
                }
            }
        }
    }
}

fn requirement_codes(cell: &str) -> Vec<String> {
    cell.split(';')
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The rows of a file whose header names the columns in any order and among others, or between
/// semicolons, such as a downloaded control register. `None` when the first row is no such
/// header, or is [`CSV_HEADER`] itself: the cells then stand in its order.
fn rows_by_header(content: &str) -> Option<Result<NumberedRows, Vec<PackProblem>>> {
    let first_line = content.trim_start_matches('\u{feff}').lines().next()?;
    if csv_rows(first_line, &CSV_HEADER).0.is_empty() {
        return None;
    }
    let malformed =
        |line: u32| PackProblem::new(ProblemCode::MalformedRow, usize::try_from(line).ok(), None);
    let table = match register_csv::read_up_to(content, &COLUMNS, usize::MAX) {
        Ok(table) => table,
        Err(FileProblem::UnclosedQuote { line } | FileProblem::MalformedQuote { line })
            if line > 1 =>
        {
            return Some(Err(vec![malformed(line)]));
        }
        Err(_) => return None,
    };
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    for row in &table.rows {
        if row.has_extra_cells {
            problems.push(malformed(row.line));
            continue;
        }
        let cell = |key| table.cell(row, key).unwrap_or_default().to_owned();
        let [title, objective, scope, review_interval, requirements] = CSV_HEADER.map(cell);
        rows.push((
            row.line as usize,
            ControlRow {
                title,
                objective,
                scope,
                review_interval,
                requirements: requirement_codes(&requirements),
            },
        ));
    }
    Some(if problems.is_empty() {
        Ok(rows)
    } else {
        Err(problems)
    })
}

/// A row that passed validation, with its requirement codes grouped by active pack.
struct ValidRow {
    title: String,
    objective: String,
    scope: String,
    interval: ReviewInterval,
    mappings: Vec<(usize, Vec<String>)>,
}

/// Checks every row against the same rules as a new control and resolves each requirement
/// code to exactly one active pack. Reports every problem, not only the first.
fn validate(
    rows: Vec<(usize, ControlRow)>,
    requirements: &HashMap<String, Vec<usize>>,
) -> Result<Vec<ValidRow>, Vec<PackProblem>> {
    let mut problems = Vec::new();
    if rows.is_empty() {
        problems.push(PackProblem::new(ProblemCode::NoControls, None, None));
    }
    let mut valid = Vec::new();
    for (line, row) in rows {
        let before = problems.len();
        let mut field = |value: &str, maximum: usize, code: ProblemCode| match text(value, maximum)
        {
            Ok(value) => value,
            Err(_) => {
                problems.push(PackProblem::new(code, Some(line), None));
                String::new()
            }
        };
        let title = if row.title.trim().is_empty() {
            field("", TITLE_MAX, ProblemCode::EmptyTitle)
        } else {
            field(&row.title, TITLE_MAX, ProblemCode::InvalidTitle)
        };
        let objective = field(&row.objective, TEXT_MAX, ProblemCode::InvalidObjective);
        let scope = field(&row.scope, TEXT_MAX, ProblemCode::InvalidScope);
        let interval = serde_json::from_value::<ReviewInterval>(serde_json::Value::String(
            row.review_interval
                .trim()
                .to_ascii_lowercase()
                .replace(['-', ' '], "_"),
        ));
        if interval.is_err() {
            problems.push(PackProblem::new(
                ProblemCode::InvalidReviewInterval,
                Some(line),
                Some(row.review_interval.trim()),
            ));
        }
        let mut mappings: Vec<(usize, Vec<String>)> = Vec::new();
        for code in &row.requirements {
            match requirements.get(code).map(Vec::as_slice) {
                Some([pack]) => match mappings.iter_mut().find(|(index, _)| index == pack) {
                    Some((_, codes)) if !codes.contains(code) => codes.push(code.clone()),
                    Some(_) => {}
                    None => mappings.push((*pack, vec![code.clone()])),
                },
                Some([]) | None => problems.push(PackProblem::new(
                    ProblemCode::UnknownRequirement,
                    Some(line),
                    Some(code),
                )),
                Some(_) => problems.push(PackProblem::new(
                    ProblemCode::AmbiguousRequirement,
                    Some(line),
                    Some(code),
                )),
            }
        }
        if let (true, Ok(interval)) = (problems.len() == before, interval) {
            valid.push(ValidRow {
                title,
                objective,
                scope,
                interval,
                mappings,
            });
        }
    }
    if problems.is_empty() {
        Ok(valid)
    } else {
        Err(problems)
    }
}

#[utoipa::path(
    post, path = "/api/starter-controls/imports", operation_id = "importControlList",
    request_body = ImportControls,
    responses(
        (status = 200, description = "The import already recorded for this request ID; nothing new was created", body = AdoptionResponse),
        (status = 201, description = "Every row created as a control at revision 1 with its requirement mappings", body = AdoptionResponse),
        (status = 400, description = "Invalid request envelope", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Starter controls or the owner unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused for a different import", body = ApiError),
        (status = 413, description = "The import is larger than this server accepts", body = ApiError),
        (status = 422, description = "The list failed validation; nothing was created", body = InvalidControlList),
        (status = 500, description = "The import could not be recorded", body = ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ImportControls>, JsonRejection>,
) -> Result<(StatusCode, Json<AdoptionResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let request_id = &input.binding.request_id;
    let digest = request_digest(&(&input.owner_member_id, input.source.digest_input()));
    lock_workspace(&mut tx, &member).await?;
    if let Some((id, recorded)) = by_request(&mut tx, &member, request_id).await? {
        if recorded != digest {
            return Err(errors::conflict(ErrorCode::RequestIdReused));
        }
        return finish(tx, member, id, StatusCode::OK).await;
    }
    require_owner(&mut tx, &member, &input.owner_member_id).await?;
    let packs = active_packs(&mut tx, &member).await?;
    let requirements = mappable_requirements(&mut tx, &member, &packs).await?;
    let rows = match input
        .source
        .rows()
        .and_then(|rows| validate(rows, &requirements))
    {
        Ok(rows) => rows,
        Err(problems) => {
            return Err(AppError::with_payload(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::InvalidControlList,
                InvalidControlList {
                    error: ErrorCode::InvalidControlList,
                    problems,
                },
            ));
        }
    };

    let adoption_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO control_adoptions
            (workspace_id, source, owner_member_id, request_digest, recorded_by_member_id, request_id)
         VALUES ($1, 'import', $2, $3, $4, $5) RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&input.owner_member_id)
    .bind(&digest)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_input)?;
    let today = today(&mut tx).await?;
    for (position, row) in rows.iter().enumerate() {
        let definition = definition(
            &row.title,
            &row.objective,
            &row.scope,
            &input.owner_member_id,
            today,
            row.interval,
            EvidenceSchedule::default(),
        )?;
        let prefix = format!("import:{adoption_id}:{position}");
        let control_id =
            create_control(&mut tx, &member, &definition, &prefix, row.interval).await?;
        for (pack, codes) in &row.mappings {
            map_and_cite_requirements(
                &mut tx,
                &member,
                control_id,
                1,
                &packs[*pack],
                codes,
                &prefix,
            )
            .await?;
        }
        sqlx::query(
            "INSERT INTO control_adoption_entries (workspace_id, adoption_id, position, control_id)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&member.workspace_id)
        .bind(adoption_id)
        .bind(position as i32)
        .bind(control_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
    }
    finish(tx, member, adoption_id, StatusCode::CREATED).await
}

async fn finish(
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    member: Member,
    id: i64,
    status: StatusCode,
) -> Result<(StatusCode, Json<AdoptionResponse>), AppError> {
    let adoption = read(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status,
        Json(AdoptionResponse {
            access: member,
            adoption,
        }),
    ))
}

/// Requirement codes controls can be mapped to in the active packs, with the index of each
/// pack in `packs` that has the code.
async fn mappable_requirements(
    connection: &mut sqlx::PgConnection,
    member: &Member,
    packs: &[ActivePack],
) -> Result<HashMap<String, Vec<usize>>, AppError> {
    let ids: Vec<i64> = packs.iter().map(|pack| pack.id).collect();
    let rows = sqlx::query_as::<_, (i64, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT r.pack_id, r.identifier FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = ANY($2) AND NOT {REQUIREMENT_IS_SECTION}"
    )))
    .bind(&member.workspace_id)
    .bind(&ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    let mut requirements: HashMap<String, Vec<usize>> = HashMap::new();
    for (pack_id, identifier) in rows {
        if let Some(index) = packs.iter().position(|pack| pack.id == pack_id) {
            requirements.entry(identifier).or_default().push(index);
        }
    }
    Ok(requirements)
}
