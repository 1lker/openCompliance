//! The evidence recorded for one framework or one control as a ZIP archive, without an audit
//! engagement. It holds what the member asking may open one by one, and says what it leaves out. It
//! is not signed and states no result: a signed package belongs to an engagement
//! ([`crate::handoff_package`]).

mod collect;
mod files;

use std::{
    collections::HashMap,
    sync::{Arc, LazyLock, Mutex, PoisonError, Weak},
};

use axum::{
    Json,
    body::Body,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{PgConnection, Postgres, Transaction, types::Json as SqlJson};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use utoipa::{IntoParams, ToSchema};

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    audit_engagement::period::EvidenceWindow,
    control_register,
    errors::{self, invalid},
    evidence_documents,
    evidence_retention::types::bind_actor,
    framework_packs::{self, Origin, PackPath},
    governance::valid_date,
    handoff_package::package::{Archive, PackageArtifact, PackageDocument, PackageError},
    people::profile_display_name_sql,
    validation::positive_id,
};

/// How many archives are put together at once, their counts included; the others wait without a
/// database connection. One can take tens of megabytes of memory while it is made.
static ARCHIVES: Semaphore = Semaphore::const_new(2);

/// The one turn each workspace has on a server that holds several, while a request uses or awaits it.
static WORKSPACES: LazyLock<Mutex<HashMap<String, Weak<Semaphore>>>> =
    LazyLock::new(Mutex::default);

/// A place among the [`ARCHIVES`], kept until the answer starts, so a slow download keeps nobody
/// waiting.
struct Turn {
    _archive: SemaphorePermit<'static>,
    _workspace: Option<OwnedSemaphorePermit>,
}

/// Waits for a [`Turn`] with no database connection held. On a server with several workspaces each
/// one holds or awaits at most one place, so that many requests of one never keep the others waiting.
async fn turn(state: &AppState, headers: &HeaderMap) -> Result<Turn, AppError> {
    // The semaphores are never closed.
    let closed = |_| errors::database_unavailable(sqlx::Error::PoolClosed);
    let workspace = if state.access.multi_workspace {
        let member = access::current_member(state, headers).await?;
        let own = workspace_turns(&member.workspace_id);
        Some(own.acquire_owned().await.map_err(closed)?)
    } else {
        None
    };
    Ok(Turn {
        _archive: ARCHIVES.acquire().await.map_err(closed)?,
        _workspace: workspace,
    })
}

/// The semaphore of one workspace. Those nobody uses any more are forgotten on the way.
fn workspace_turns(workspace: &str) -> Arc<Semaphore> {
    let mut workspaces = WORKSPACES.lock().unwrap_or_else(PoisonError::into_inner);
    workspaces.retain(|_, turns| turns.strong_count() > 0);
    if let Some(turns) = workspaces.get(workspace).and_then(Weak::upgrade) {
        return turns;
    }
    let turns = Arc::new(Semaphore::new(1));
    workspaces.insert(workspace.to_owned(), Arc::downgrade(&turns));
    turns
}

/// The first and last day the evidence is about. Without them the archive holds the evidence in
/// use now.
#[derive(Clone, Copy, Debug, Default, Deserialize, IntoParams)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct ArchivePeriod {
    /// First day of the period. Requires `to`.
    from: Option<NaiveDate>,
    /// Last day of the period, included. Requires `from`.
    to: Option<NaiveDate>,
}

impl ArchivePeriod {
    /// The days asked for, in years the database can hold; `None` for the evidence in use now.
    fn window(self) -> Result<Option<EvidenceWindow>, AppError> {
        match (self.from, self.to) {
            (None, None) => Ok(None),
            (Some(from), Some(to)) if from <= to && valid_date(from) && valid_date(to) => Ok(Some(
                EvidenceWindow::period(from, to.succ_opt().ok_or_else(invalid)?),
            )),
            _ => Err(invalid()),
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DownloadEvidenceArchive {
    workspace_id: String,
    member_id: String,
    /// First day of the period. Requires `to`; without both, the evidence in use now.
    #[schema(nullable = false)]
    from: Option<NaiveDate>,
    /// Last day of the period, included.
    #[schema(nullable = false)]
    to: Option<NaiveDate>,
}

/// What the archive would hold for this member now.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceArchiveSummary {
    access: Member,
    /// Controls the archive lists, with or without evidence.
    controls: usize,
    /// Stored files, each version once.
    documents: usize,
    document_bytes: u64,
    /// Attached check results with their stored facts.
    checks: usize,
    /// Policy revisions in force.
    policies: usize,
    /// Approved Statements of Applicability: one when an evidence item is linked to it, or none.
    statements: usize,
    /// Evidence recorded without a stored file; the archive lists it.
    records: usize,
    /// Automated test results; the archive lists them.
    tests: usize,
    /// Files, policies, pictures of policies and the statement the archive names as left out: deleted,
    /// without a version in force, not open to this member or too large.
    left_out: usize,
}

/// What an archive is about.
enum Subject {
    Framework(framework_packs::ActivePack),
    Control {
        id: i64,
        revision: i32,
        title: String,
    },
}

impl Subject {
    fn title(&self) -> &str {
        match self {
            Self::Framework(pack) => &pack.name,
            Self::Control { title, .. } => title,
        }
    }

    /// The part of the file name that says what the archive is about.
    fn file_stem(&self) -> String {
        match self {
            Self::Framework(pack) => format!("{}-{}", pack.framework, pack.edition),
            Self::Control { id, .. } => format!("control-{id}"),
        }
    }
}

async fn framework(
    connection: &mut PgConnection,
    member: &Member,
    path: Result<Path<PackPath>, PathRejection>,
) -> Result<Subject, AppError> {
    let Path(path) = path.map_err(|_| errors::not_found())?;
    Ok(Subject::Framework(
        framework_packs::require_active_pack(connection, member, path).await?,
    ))
}

async fn control(
    connection: &mut PgConnection,
    member: &Member,
    id: &str,
) -> Result<Subject, AppError> {
    let id = positive_id(id)?;
    let (revision, title) = sqlx::query_as::<_, (i32, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT current.revision, current.definition->>'title'
         FROM ({}) current WHERE current.id = $2",
        control_register::current_control_definitions_including_retired()
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(errors::not_found)?;
    Ok(Subject::Control {
        id,
        revision,
        title,
    })
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/evidence-archive",
    operation_id = "readFrameworkEvidenceArchive",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ArchivePeriod
    ),
    responses(
        (status = 200, description = "What a ZIP of the framework's evidence would hold for this member", body = EvidenceArchiveSummary),
        (status = 400, description = "Invalid period", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 422, description = "More evidence than one archive holds (export_too_large)", body = ApiError),
        (status = 500, description = "Evidence could not be read", body = ApiError)
    )
)]
pub async fn framework_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    period: Result<Query<ArchivePeriod>, QueryRejection>,
) -> Result<Json<EvidenceArchiveSummary>, AppError> {
    let _turn = turn(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let subject = framework(&mut tx, &member, path).await?;
    summary(tx, member, &subject, period).await
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-archive",
    operation_id = "readControlEvidenceArchive",
    params(("id" = String, Path, description = "Control ID"), ArchivePeriod),
    responses(
        (status = 200, description = "What a ZIP of the control's evidence would hold for this member", body = EvidenceArchiveSummary),
        (status = 400, description = "Invalid control or period", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 422, description = "More evidence than one archive holds (export_too_large)", body = ApiError),
        (status = 500, description = "Evidence could not be read", body = ApiError)
    )
)]
pub async fn control_summary(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    period: Result<Query<ArchivePeriod>, QueryRejection>,
) -> Result<Json<EvidenceArchiveSummary>, AppError> {
    let _turn = turn(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let subject = control(&mut tx, &member, &id).await?;
    summary(tx, member, &subject, period).await
}

async fn summary(
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    subject: &Subject,
    period: Result<Query<ArchivePeriod>, QueryRejection>,
) -> Result<Json<EvidenceArchiveSummary>, AppError> {
    let Query(period) = period.map_err(|_| invalid())?;
    let window = period.window()?;
    let found = collect::collect(&mut tx, &member, subject, window).await?;
    let (written_at, generated) = generate(&mut tx, &member, subject, window, &found).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    // Written once here too, so that an archive over the limit is refused before its counts are shown.
    let documents = found.documents();
    archive(
        written_at,
        &generated,
        &found.policy_pictures,
        found.documents().into_values().collect(),
    )?;
    Ok(Json(EvidenceArchiveSummary {
        controls: found.controls.len(),
        document_bytes: documents.values().map(|document| document.size).sum(),
        documents: documents.len(),
        checks: found.checks().len(),
        policies: found.policies.len(),
        statements: usize::from(found.statement.is_some()),
        records: found.records(),
        tests: found.tests.len(),
        left_out: found.left_out(),
        access: member,
    }))
}

#[utoipa::path(
    post, path = "/api/framework-packs/{origin}/{framework}/{edition}/evidence-archive",
    operation_id = "downloadFrameworkEvidenceArchive",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    request_body = DownloadEvidenceArchive,
    responses(
        (status = 200, description = "ZIP archive: README.txt, controls.csv, evidence.csv, tests.csv, the stored files, the attached check results, the policies in force and the approved Statement of Applicability. It is not signed and holds only what the member may open.", content_type = "application/zip", body = Vec<u8>),
        (status = 400, description = "Invalid period or actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 422, description = "More evidence than one archive holds (export_too_large)", body = ApiError),
        (status = 500, description = "Evidence or a stored file unavailable", body = ApiError)
    )
)]
pub async fn framework_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<DownloadEvidenceArchive>, JsonRejection>,
) -> Result<Response, AppError> {
    let _turn = turn(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let window = bound_window(&member, payload)?;
    let subject = framework(&mut tx, &member, path).await?;
    download(&state, tx, &member, &subject, window).await
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-archive",
    operation_id = "downloadControlEvidenceArchive",
    params(("id" = String, Path, description = "Control ID")),
    request_body = DownloadEvidenceArchive,
    responses(
        (status = 200, description = "ZIP archive with the same files as a framework's, for one control", content_type = "application/zip", body = Vec<u8>),
        (status = 400, description = "Invalid control, period or actor binding", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or actor binding refused", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 422, description = "More evidence than one archive holds (export_too_large)", body = ApiError),
        (status = 500, description = "Evidence or a stored file unavailable", body = ApiError)
    )
)]
pub async fn control_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    payload: Result<Json<DownloadEvidenceArchive>, JsonRejection>,
) -> Result<Response, AppError> {
    let _turn = turn(&state, &headers).await?;
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let window = bound_window(&member, payload)?;
    let subject = control(&mut tx, &member, &id).await?;
    download(&state, tx, &member, &subject, window).await
}

fn bound_window(
    member: &Member,
    payload: Result<Json<DownloadEvidenceArchive>, JsonRejection>,
) -> Result<Option<EvidenceWindow>, AppError> {
    let Json(request) = payload.map_err(|_| invalid())?;
    bind_actor(member, &request.workspace_id, &request.member_id)?;
    ArchivePeriod {
        from: request.from,
        to: request.to,
    }
    .window()
}

async fn download(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    member: &Member,
    subject: &Subject,
    window: Option<EvidenceWindow>,
) -> Result<Response, AppError> {
    let found = collect::collect(&mut tx, member, subject, window).await?;
    let documents = found.documents();
    let store = if documents.is_empty() {
        None
    } else {
        let store = evidence_documents::storage(state)?.clone();
        let digests = documents
            .values()
            .map(|document| document.digest.clone())
            .collect();
        store.verify_references(digests).await.map_err(|_| {
            tracing::error!("Evidence document bytes are missing");
            unavailable()
        })?;
        Some(store)
    };
    for (document_id, version) in documents.keys() {
        evidence_documents::record_download(&mut tx, member, *document_id, *version).await?;
    }
    let (written_at, generated) = generate(&mut tx, member, subject, window, &found).await?;
    let archive = archive(
        written_at,
        &generated,
        &found.policy_pictures,
        documents.into_values().collect(),
    )?;
    record(&mut tx, member, subject).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    let length = HeaderValue::from(archive.length);
    Ok(crate::attachment::response_with_headers(
        "application/zip",
        &file_name(subject, window),
        Body::from_stream(archive.into_stream(store)),
        [(header::CONTENT_LENGTH, length)],
    ))
}

/// The archive's own files, and when they were written.
async fn generate(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    subject: &Subject,
    window: Option<EvidenceWindow>,
    found: &collect::Collected,
) -> Result<(DateTime<Utc>, Vec<PackageArtifact>), AppError> {
    let (written_at, written_by) = sqlx::query_as::<_, (DateTime<Utc>, Option<String>)>(concat!(
        "SELECT statement_timestamp(),
                (SELECT ",
        profile_display_name_sql!(),
        " FROM workspace_member_profiles
                 WHERE workspace_id = $1 AND member_id = $2)"
    ))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;
    let facts = files::Facts {
        subject,
        window,
        written_at,
        written_by: written_by.as_deref().unwrap_or(&member.member_id),
    };
    let generated = files::generate(tx, member, found, &facts).await?;
    Ok((written_at, generated))
}

fn archive(
    written_at: DateTime<Utc>,
    generated: &[PackageArtifact],
    pictures: &[PackageArtifact],
    documents: Vec<PackageDocument>,
) -> Result<Archive, AppError> {
    let generated: Vec<(&str, &[u8])> = generated
        .iter()
        .chain(pictures)
        .map(|file| (file.path.as_str(), file.bytes.as_slice()))
        .collect();
    Archive::new(written_at, &generated, documents).map_err(|error| match error {
        PackageError::TooLarge => too_large(),
        PackageError::Signing(_) | PackageError::Unavailable => unavailable(),
    })
}

fn file_name(subject: &Subject, window: Option<EvidenceWindow>) -> String {
    let stem = subject.file_stem();
    match window.and_then(files::days) {
        Some((from, to)) => format!("evidence-{stem}-{from}-to-{to}.zip"),
        None => format!("evidence-{stem}.zip"),
    }
}

/// Records in Activity whose evidence left the workspace, beside the download of each stored file.
async fn record(
    connection: &mut PgConnection,
    member: &Member,
    subject: &Subject,
) -> Result<(), AppError> {
    let (framework, control) = match subject {
        Subject::Framework(pack) => (
            Some(SqlJson(
                json!({ "id": pack.id.to_string(), "displayName": pack.name }),
            )),
            None,
        ),
        Subject::Control { id, revision, .. } => (None, Some((*id, *revision))),
    };
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, program_record, control_id, control_revision)
         VALUES ($1, $2, 'evidence_exported', $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(framework)
    .bind(control.map(|(id, _)| id))
    .bind(control.map(|(_, revision)| revision))
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

fn too_large() -> AppError {
    errors::unprocessable(ErrorCode::ExportTooLarge)
}

fn unavailable() -> AppError {
    AppError::internal(ErrorCode::EvidenceUnavailable)
}
