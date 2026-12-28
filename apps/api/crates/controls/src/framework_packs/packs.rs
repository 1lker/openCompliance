//! Pack catalogue, custom imports and per-workspace activation.

pub mod tokens;

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, WriteBinding,
    applicability::REQUIREMENT_APPLIES,
    catalogue,
    format::{self, CsvHeader, PackProblem, ValidPack},
    publisher,
    readiness::{self, PackTarget, ReadinessFigure},
    recorded_pack,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::Member,
    config::DueSoonWindow,
    control_register::{ControlQuery, PAGE_SIZE},
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    file_turns,
    validation::positive_id,
};

/// The columns and joins every pack summary reads; a caller appends its `WHERE` clause. Both counts
/// are over requirements, never sections, so they agree with the gap view's `counts`.
fn summary_select() -> String {
    format!(
        "SELECT p.id, p.superseded, p.origin, p.framework, p.edition, p.source_edition, p.name, p.source_note,
           p.licence_note, p.recorded_by_member_id, p.recorded_at,
           (SELECT count(*) FROM framework_pack_requirements r
            WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
              AND NOT {REQUIREMENT_IS_SECTION} AND {REQUIREMENT_APPLIES}) AS requirement_count,
           (SELECT count(*) FROM framework_pack_requirements r
            WHERE (r.workspace_id, r.pack_id) = (p.workspace_id, p.id)
              AND NOT {REQUIREMENT_IS_SECTION} AND {REQUIREMENT_APPLIES}
              AND EXISTS (
                  SELECT 1 FROM framework_requirement_mappings m
                  JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
                  WHERE (m.workspace_id, m.requirement_id) = (r.workspace_id, r.id)
                    AND m.unmapped_at IS NULL
                    AND c.retired_at IS NULL
              )) AS mapped_requirement_count,
           latest.active AS activation_active,
           latest.recorded_by_member_id AS activation_member_id,
           latest.recorded_at AS activation_recorded_at
    FROM framework_packs p
    LEFT JOIN LATERAL (
        SELECT a.active, a.recorded_by_member_id, a.recorded_at FROM framework_pack_activations a
        WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
        ORDER BY a.id DESC LIMIT 1
    ) latest ON TRUE"
    )
}

#[derive(FromRow)]
struct SummaryRow {
    superseded: bool,
    id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    source_edition: Option<String>,
    name: String,
    source_note: String,
    licence_note: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
    requirement_count: i64,
    mapped_requirement_count: i64,
    activation_active: Option<bool>,
    activation_member_id: Option<String>,
    activation_recorded_at: Option<DateTime<Utc>>,
}

#[derive(FromRow)]
struct ActiveSummaryRow {
    superseded: bool,
    id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    source_edition: Option<String>,
    name: String,
    source_note: String,
    licence_note: String,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
    has_legacy_framework: bool,
    activation_active: Option<bool>,
    activation_member_id: Option<String>,
    activation_recorded_at: Option<DateTime<Utc>>,
}

/// An active pack's row ID, legacy-framework flag, and summary metadata without requirement count
/// subqueries, for a caller that reads requirements itself.
pub(super) struct ActivePackBase {
    pub(super) id: i64,
    pub(super) has_legacy_framework: bool,
    pub(super) summary: PackSummary,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Activation {
    active: bool,
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Recorded {
    recorded_by_member_id: String,
    recorded_at: DateTime<Utc>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackSummary {
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    pub(super) superseded: bool,
    /// The workspace's row of the pack, when it recorded one.
    #[serde(skip)]
    id: Option<i64>,
    origin: Origin,
    framework: String,
    edition: String,
    /// The edition as the source names it, when the pack gives it apart from `edition`.
    #[serde(skip_serializing_if = "Option::is_none")]
    source_edition: Option<String>,
    name: String,
    source_note: String,
    licence_note: String,
    /// `true` for a shipped pack whose identifiers this project assigned, because its source does
    /// not number its requirements; left out when the identifiers are the source's own.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schema(required = false)]
    assigned_identifiers: bool,
    requirement_count: i64,
    /// Requirements with at least one mapped control, out of `requirementCount`.
    mapped_requirement_count: i64,
    active: bool,
    /// Latest activation change in this workspace, if the pack was ever activated.
    #[schema(required = true)]
    activation: Option<Activation>,
    /// When this workspace recorded the pack: the import for custom packs, the first activation for shipped ones.
    #[schema(required = true)]
    recorded: Option<Recorded>,
    /// How ready the framework is today: requirements met out of those that apply. Only on an active pack.
    #[serde(skip_serializing_if = "Option::is_none")]
    readiness: Option<ReadinessFigure>,
    /// Evidence counts from the same reading as the active framework list figure.
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_progress: Option<readiness::EvidenceProgress>,
}

impl PackSummary {
    /// The summary with its requirement and mapped-requirement counts, for a caller that already
    /// read the pack's requirements and mappings.
    pub(crate) fn with_counts(
        mut self,
        requirement_count: i64,
        mapped_requirement_count: i64,
    ) -> Self {
        self.requirement_count = requirement_count;
        self.mapped_requirement_count = mapped_requirement_count;
        self
    }

    /// The summary with the framework's readiness figure, read when the pack is active.
    pub(crate) fn with_readiness(mut self, figure: Option<ReadinessFigure>) -> Self {
        self.readiness = figure.filter(|_| self.active);
        self
    }
}

/// Adds today's readiness figure to each active pack, as every surface shows it.
async fn add_readiness(
    connection: &mut PgConnection,
    member: &Member,
    packs: &mut [PackSummary],
    window: Option<DueSoonWindow>,
) -> Result<(), AppError> {
    let judged = judge_active(connection, member, packs, window).await?;
    for pack in packs.iter_mut().filter(|p| p.active) {
        if let Some(reading) = pack.id.and_then(|id| judged.get(&id)) {
            pack.readiness = Some(reading.report.figure().clone());
            pack.evidence_progress = Some(reading.report.evidence_progress());
        }
    }
    Ok(())
}

async fn judge_active(
    connection: &mut PgConnection,
    member: &Member,
    packs: &[PackSummary],
    window: Option<DueSoonWindow>,
) -> Result<std::collections::HashMap<i64, readiness::Judged>, AppError> {
    let active: Vec<_> = packs
        .iter()
        .filter(|p| p.active)
        .filter_map(|pack| {
            pack.id.map(|id| {
                (
                    id,
                    PackPath {
                        origin: pack.origin,
                        framework: pack.framework.clone(),
                        edition: pack.edition.clone(),
                    },
                )
            })
        })
        .collect();
    let targets: Vec<_> = active
        .iter()
        .map(|(id, path)| PackTarget { id: *id, path })
        .collect();
    readiness::compute_many(connection, member, &targets, window, None).await
}

impl From<SummaryRow> for PackSummary {
    fn from(row: SummaryRow) -> Self {
        let activation = match (
            row.activation_active,
            row.activation_member_id,
            row.activation_recorded_at,
        ) {
            (Some(active), Some(recorded_by_member_id), Some(recorded_at)) => Some(Activation {
                active,
                recorded_by_member_id,
                recorded_at,
            }),
            _ => None,
        };
        let assigned_identifiers =
            row.origin == Origin::Shipped && catalogue::assigns_identifiers(&row.framework);
        Self {
            id: Some(row.id),
            superseded: row.superseded,
            origin: row.origin,
            framework: row.framework,
            edition: row.edition,
            source_edition: row.source_edition,
            name: row.name,
            source_note: row.source_note,
            licence_note: row.licence_note,
            assigned_identifiers,
            requirement_count: row.requirement_count,
            mapped_requirement_count: row.mapped_requirement_count,
            active: activation
                .as_ref()
                .is_some_and(|activation| activation.active),
            activation,
            recorded: Some(Recorded {
                recorded_by_member_id: row.recorded_by_member_id,
                recorded_at: row.recorded_at,
            }),
            readiness: None,
            evidence_progress: None,
        }
    }
}

/// A pack resolved for a read-only preview request, even when inactive or unrecorded.
pub(super) enum PackTargetBase {
    Active(ActivePackBase),
    InactiveRecorded { id: i64, summary: PackSummary },
    InactiveShipped(&'static ValidPack),
}

pub(super) fn unrecorded(pack: &ValidPack) -> PackSummary {
    PackSummary {
        id: None,
        superseded: false,
        origin: Origin::Shipped,
        framework: pack.file.framework.clone(),
        edition: pack.file.edition.clone(),
        source_edition: pack.file.source_edition.clone(),
        name: pack.file.name.clone(),
        source_note: pack.file.source_note.clone(),
        licence_note: pack.file.licence_note.clone(),
        assigned_identifiers: catalogue::assigns_identifiers(&pack.file.framework),
        requirement_count: pack.requirement_count(),
        mapped_requirement_count: 0,
        active: false,
        activation: None,
        recorded: None,
        readiness: None,
        evidence_progress: None,
    }
}

/// The pack's summary with its readiness figure when it is active.
pub(super) async fn summary(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    window: Option<DueSoonWindow>,
) -> Result<PackSummary, AppError> {
    let mut pack = [bare_summary(connection, member, path).await?];
    add_readiness(connection, member, &mut pack, window).await?;
    let [pack] = pack;
    Ok(pack)
}

/// Resolves a pack for [`super::gaps::requirements`]: active packs always resolve, and when
/// `allow_preview` is true an inactive recorded pack or an unrecorded shipped pack resolves for a
/// read-only preview instead of returning `409 pack_inactive`.
pub(super) async fn requirements_target(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    allow_preview: bool,
) -> Result<PackTargetBase, AppError> {
    let row = sqlx::query_as::<_, ActiveSummaryRow>(
        "SELECT p.id, p.superseded, p.origin, p.framework, p.edition, p.source_edition, p.name, p.source_note,
                p.licence_note, p.recorded_by_member_id, p.recorded_at,
                p.legacy_framework IS NOT NULL AS has_legacy_framework,
                latest.active AS activation_active,
                latest.recorded_by_member_id AS activation_member_id,
                latest.recorded_at AS activation_recorded_at
         FROM framework_packs p
         LEFT JOIN LATERAL (
             SELECT a.active, a.recorded_by_member_id, a.recorded_at FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON TRUE
         WHERE p.workspace_id = $1 AND p.origin = $2 AND p.framework = $3 AND p.edition = $4",
    )
    .bind(&member.workspace_id)
    .bind(path.origin)
    .bind(&path.framework)
    .bind(&path.edition)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?;
    match row {
        Some(row) if row.activation_active == Some(true) => {
            let id = row.id;
            let has_legacy_framework = row.has_legacy_framework;
            let summary = summary_from_active_row(row);
            Ok(PackTargetBase::Active(ActivePackBase {
                id,
                has_legacy_framework,
                summary,
            }))
        }
        Some(row) if allow_preview => {
            let id = row.id;
            let summary = summary_from_active_row(row);
            Ok(PackTargetBase::InactiveRecorded { id, summary })
        }
        Some(_) => Err(conflict(ErrorCode::PackInactive)),
        None if path.origin == Origin::Shipped => {
            let Some(pack) = catalogue::find(&path.framework, &path.edition) else {
                return Err(not_found());
            };
            if allow_preview {
                Ok(PackTargetBase::InactiveShipped(pack))
            } else {
                Err(conflict(ErrorCode::PackInactive))
            }
        }
        None => Err(not_found()),
    }
}

fn summary_from_active_row(row: ActiveSummaryRow) -> PackSummary {
    PackSummary::from(SummaryRow {
        superseded: row.superseded,
        id: row.id,
        origin: row.origin,
        framework: row.framework,
        edition: row.edition,
        source_edition: row.source_edition,
        name: row.name,
        source_note: row.source_note,
        licence_note: row.licence_note,
        recorded_by_member_id: row.recorded_by_member_id,
        recorded_at: row.recorded_at,
        requirement_count: 0,
        mapped_requirement_count: 0,
        activation_active: row.activation_active,
        activation_member_id: row.activation_member_id,
        activation_recorded_at: row.activation_recorded_at,
    })
}

/// The pack's summary without its readiness figure, for a caller that judged readiness itself.
pub(super) async fn bare_summary(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
) -> Result<PackSummary, AppError> {
    let row = sqlx::query_as::<_, SummaryRow>(sqlx::AssertSqlSafe(format!(
        "{} WHERE p.workspace_id = $1 AND p.origin = $2 AND p.framework = $3 AND p.edition = $4",
        summary_select()
    )))
    .bind(&member.workspace_id)
    .bind(path.origin)
    .bind(&path.framework)
    .bind(&path.edition)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)?;
    match row {
        Some(row) => Ok(row.into()),
        None if path.origin == Origin::Shipped => catalogue::find(&path.framework, &path.edition)
            .map(unrecorded)
            .ok_or_else(not_found),
        None => Err(not_found()),
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PackList {
    access: Member,
    /// Shipped packs first (on the first page only), then custom packs, newest first.
    packs: Vec<PackSummary>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(Deserialize)]
pub struct PackListQuery {
    before: Option<String>,
    readiness: Option<bool>,
}

#[utoipa::path(
    get, path = "/api/framework-packs", operation_id = "listFrameworkPacks",
    params(
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page"),
        ("readiness" = Option<bool>, Query, description = "false leaves out readiness and evidenceProgress, which take most of the time; true when omitted")
    ),
    responses(
        (status = 200, description = "Shipped and custom framework packs with their activation state in this workspace", body = PackList),
        (status = 400, description = "Invalid page cursor or readiness", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Framework packs unavailable in this scope", body = ApiError),
        (status = 500, description = "Framework packs could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    query: Result<Query<PackListQuery>, QueryRejection>,
) -> Result<Json<PackList>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let (mut packs, next_before) = page(&mut tx, &member, before).await?;
    if query.readiness.unwrap_or(true) {
        add_readiness(
            &mut tx,
            &member,
            &mut packs,
            window.map(|Extension(window)| window),
        )
        .await?;
    }
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(PackList {
        access: member,
        packs,
        next_before,
    }))
}

async fn page(
    connection: &mut PgConnection,
    member: &Member,
    before: Option<i64>,
) -> Result<(Vec<PackSummary>, Option<String>), AppError> {
    let mut packs = Vec::new();
    if before.is_none() {
        let shipped = sqlx::query_as::<_, SummaryRow>(sqlx::AssertSqlSafe(format!(
            "{} WHERE p.workspace_id = $1 AND p.origin = 'shipped'",
            summary_select()
        )))
        .bind(&member.workspace_id)
        .fetch_all(&mut *connection)
        .await
        .map_err(database_unavailable)?;
        let mut shipped: Vec<Option<SummaryRow>> = shipped.into_iter().map(Some).collect();
        for pack in catalogue::all() {
            let recorded = shipped.iter_mut().find(|row| {
                row.as_ref().is_some_and(|row| {
                    row.framework == pack.file.framework && row.edition == pack.file.edition
                })
            });
            packs.push(match recorded.and_then(Option::take) {
                Some(row) => row.into(),
                None => unrecorded(pack),
            });
        }
        // Editions this workspace recorded that no longer ship stay readable.
        packs.extend(shipped.into_iter().flatten().map(PackSummary::from));
    }
    let mut custom = sqlx::query_as::<_, SummaryRow>(sqlx::AssertSqlSafe(format!(
        "{} WHERE p.workspace_id = $1 AND p.origin = 'custom' AND ($2::bigint IS NULL OR p.id < $2)
         ORDER BY p.id DESC LIMIT $3",
        summary_select()
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let next_before = if custom.len() > PAGE_SIZE {
        custom.truncate(PAGE_SIZE);
        custom.last().map(|row| row.id.to_string())
    } else {
        None
    };
    packs.extend(custom.into_iter().map(PackSummary::from));
    Ok((packs, next_before))
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "format", rename_all = "snake_case")]
pub(crate) enum ImportSource {
    /// A pack file in the documented JSON format.
    Json { content: String },
    /// Rows of identifier, title, parent; an optional header row is skipped.
    #[serde(rename_all = "camelCase")]
    Csv {
        content: String,
        framework: String,
        name: String,
        edition: String,
        source_note: String,
        licence_note: String,
    },
    /// A publisher's own, unmodified file, base64-encoded: the BSI C5 machine-readable archive,
    /// the VDA ISA workbook, the CIS Controls workbook or the ISO/IEC 42001:2023 English EPUB.
    Publisher {
        publisher: publisher::Publisher,
        content: String,
    },
}

impl ImportSource {
    /// Reads the source off the async workers; a publisher's file waits for its turn. Call it with
    /// no database connection held.
    async fn read(self) -> Result<Result<ValidPack, Vec<PackProblem>>, AppError> {
        let turn = match &self {
            Self::Publisher { .. } => Some(file_turns::workbook().await?),
            Self::Json { .. } | Self::Csv { .. } => None,
        };
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            self.parse()
        })
        .await
        .map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
    }

    fn parse(self) -> Result<ValidPack, Vec<PackProblem>> {
        let mut pack = match self {
            Self::Json { content } => format::parse_json(&content),
            Self::Publisher { publisher, content } => {
                use base64::Engine;
                match base64::engine::general_purpose::STANDARD.decode(content.trim()) {
                    Ok(bytes) => publisher::parse(publisher, bytes),
                    Err(_) => Err(vec![PackProblem::new(
                        format::ProblemCode::MalformedFile,
                        None,
                        None,
                    )]),
                }
            }
            Self::Csv {
                content,
                framework,
                name,
                edition,
                source_note,
                licence_note,
            } => format::parse_csv(
                CsvHeader {
                    framework,
                    name,
                    edition,
                    source_note,
                    licence_note,
                },
                &content,
            ),
        }?;
        // Custom packs never resolve free-text citations as if they were an official edition.
        pack.file.legacy_framework = None;
        Ok(pack)
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportPack {
    #[serde(flatten)]
    binding: WriteBinding,
    #[serde(flatten)]
    source: ImportSource,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PreviewRequirement {
    identifier: String,
    title: String,
    #[schema(required = true)]
    parent: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    access: Member,
    /// Problems in file order; an empty list means the pack can be imported.
    problems: Vec<PackProblem>,
    #[schema(required = true)]
    framework: Option<String>,
    #[schema(required = true)]
    edition: Option<String>,
    #[schema(required = true)]
    name: Option<String>,
    requirements: Vec<PreviewRequirement>,
    /// True when this workspace already holds the identical custom pack.
    unchanged: bool,
}

#[utoipa::path(
    post, path = "/api/framework-packs/imports/preview", operation_id = "previewFrameworkPackImport",
    request_body = ImportPack,
    responses(
        (status = 200, description = "Validation result; nothing is stored", body = ImportPreview),
        (status = 400, description = "Invalid request envelope", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Framework packs unavailable in this scope", body = ApiError),
        (status = 500, description = "The preview could not be prepared", body = ApiError)
    )
)]
pub async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ImportPack>, JsonRejection>,
) -> Result<Json<ImportPreview>, AppError> {
    let member = crate::access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let read = input.source.read().await?;
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    input.binding.authorize(&member)?;
    let preview = match read {
        Err(problems) => ImportPreview {
            access: member.clone(),
            problems,
            framework: None,
            edition: None,
            name: None,
            requirements: Vec::new(),
            unchanged: false,
        },
        Ok(pack) => {
            let digest = sqlx::query_scalar::<_, String>(
                "SELECT content_digest FROM framework_packs
                 WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND edition = $3",
            )
            .bind(&member.workspace_id)
            .bind(&pack.file.framework)
            .bind(&pack.file.edition)
            .fetch_optional(&mut *tx)
            .await
            .map_err(database_unavailable)?;
            ImportPreview {
                access: member.clone(),
                problems: Vec::new(),
                unchanged: digest.as_deref() == Some(pack.digest.as_str()),
                requirements: pack
                    .file
                    .requirements
                    .iter()
                    .map(|requirement| PreviewRequirement {
                        identifier: requirement.identifier.clone(),
                        title: requirement.title.clone(),
                        parent: requirement.parent.clone(),
                    })
                    .collect(),
                framework: Some(pack.file.framework),
                edition: Some(pack.file.edition),
                name: Some(pack.file.name),
            }
        }
    };
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(preview))
}

#[derive(Serialize, ToSchema)]
pub struct PackResponse {
    access: Member,
    pack: PackSummary,
}

#[derive(Serialize, ToSchema)]
pub(crate) struct InvalidPack {
    error: ErrorCode,
    problems: Vec<PackProblem>,
}

#[utoipa::path(
    post, path = "/api/framework-packs/imports", operation_id = "importFrameworkPack",
    request_body = ImportPack,
    responses(
        (status = 200, description = "The identical custom pack is already recorded; nothing changed", body = PackResponse),
        (status = 201, description = "Custom pack recorded and activated", body = PackResponse),
        (status = 400, description = "Invalid request envelope", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Framework packs unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID reused, or this framework edition already holds different requirements", body = ApiError),
        (status = 422, description = "The pack failed validation; nothing was imported", body = InvalidPack),
        (status = 500, description = "The pack could not be recorded", body = ApiError)
    )
)]
pub async fn import(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<ImportPack>, JsonRejection>,
) -> Result<(StatusCode, Json<PackResponse>), AppError> {
    let window = window.map(|Extension(window)| window);
    let member = crate::access::current_member(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let read = input.source.read().await?;
    let (mut tx, member) = crate::access::guard_locking_workspace(&state, &headers).await?;
    input.binding.authorize(&member)?;
    let request_id = input.binding.request_id;
    let pack = match read {
        Ok(pack) => pack,
        Err(problems) => {
            return Err(AppError::with_payload(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::InvalidPack,
                InvalidPack {
                    error: ErrorCode::InvalidPack,
                    problems,
                },
            ));
        }
    };
    let path = PackPath {
        origin: Origin::Custom,
        framework: pack.file.framework.clone(),
        edition: pack.file.edition.clone(),
    };
    let replay = sqlx::query_as::<_, (String, String, String)>(
        "SELECT framework, edition, content_digest FROM framework_packs
         WHERE workspace_id = $1 AND recorded_by_member_id = $2 AND request_id = $3 AND origin = 'custom'",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some(recorded) = replay {
        if recorded != (path.framework.clone(), path.edition.clone(), pack.digest) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return finish(tx, member, &path, StatusCode::OK, window).await;
    }
    let created = insert_pack(&mut tx, &member, &path, &pack, &request_id).await?;
    if !created {
        let digest = sqlx::query_scalar::<_, String>(
            "SELECT content_digest FROM framework_packs
             WHERE workspace_id = $1 AND origin = 'custom' AND framework = $2 AND edition = $3
             FOR UPDATE",
        )
        .bind(&member.workspace_id)
        .bind(&path.framework)
        .bind(&path.edition)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        if digest != pack.digest {
            return Err(conflict(ErrorCode::PackEditionExists));
        }
        return finish(tx, member, &path, StatusCode::OK, window).await;
    }
    let pack_row = recorded_pack(&mut tx, &member, &path, true)
        .await?
        .ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))?;
    record_activation(&mut tx, &member, pack_row.id, true, &request_id).await?;
    finish(tx, member, &path, StatusCode::CREATED, window).await
}

pub(super) async fn finish(
    mut tx: sqlx::Transaction<'static, sqlx::Postgres>,
    member: Member,
    path: &PackPath,
    status: StatusCode,
    window: Option<DueSoonWindow>,
) -> Result<(StatusCode, Json<PackResponse>), AppError> {
    let pack = summary(&mut tx, &member, path, window).await?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok((
        status,
        Json(PackResponse {
            access: member,
            pack,
        }),
    ))
}

/// Ensures a shipped framework pack is recorded and active in the workspace, returning its pack ID.
pub async fn ensure_shipped_pack_active(
    connection: &mut PgConnection,
    member: &Member,
    framework: &str,
    edition: &str,
    request_id: &str,
) -> Result<i64, AppError> {
    let path = PackPath {
        origin: Origin::Shipped,
        framework: framework.to_owned(),
        edition: edition.to_owned(),
    };
    let mut pack = recorded_pack(connection, member, &path, true).await?;
    if pack.is_none() {
        let shipped = catalogue::find(framework, edition).ok_or_else(not_found)?;
        insert_pack(connection, member, &path, shipped, request_id).await?;
        pack = recorded_pack(connection, member, &path, true).await?;
    }
    let pack = pack.ok_or_else(|| database_unavailable(sqlx::Error::RowNotFound))?;
    if !pack.active {
        record_activation(connection, member, pack.id, true, request_id).await?;
    }
    Ok(pack.id)
}

/// Records a pack and its requirements. Returns false when the workspace already holds
/// this origin, framework and edition.
pub(super) async fn insert_pack(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    pack: &ValidPack,
    request_id: &str,
) -> Result<bool, AppError> {
    let file = &pack.file;
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO framework_packs
            (workspace_id, origin, framework, edition, name, source_note, licence_note,
             legacy_framework, content_digest, recorded_by_member_id, request_id, source_edition)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::control_framework, $9, $10, $11, $12)
         ON CONFLICT (workspace_id, origin, framework, edition) DO NOTHING RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(path.origin)
    .bind(&file.framework)
    .bind(&file.edition)
    .bind(&file.name)
    .bind(&file.source_note)
    .bind(&file.licence_note)
    .bind(&file.legacy_framework)
    .bind(&pack.digest)
    .bind(&member.member_id)
    .bind(request_id)
    .bind(&file.source_edition)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_input)?;
    let Some(id) = id else {
        return Ok(false);
    };
    let positions: Vec<i32> = (0..file.requirements.len() as i32).collect();
    let identifiers: Vec<&str> = file
        .requirements
        .iter()
        .map(|requirement| requirement.identifier.as_str())
        .collect();
    let titles: Vec<&str> = file
        .requirements
        .iter()
        .map(|requirement| requirement.title.as_str())
        .collect();
    let parents: Vec<Option<&str>> = file
        .requirements
        .iter()
        .map(|requirement| requirement.parent.as_deref())
        .collect();
    let descriptions: Vec<Option<&str>> = file
        .requirements
        .iter()
        .map(|requirement| requirement.description.as_deref())
        .collect();
    let sections: Vec<Option<bool>> = file
        .requirements
        .iter()
        .map(|requirement| requirement.section)
        .collect();
    // Plain text and dates always serialize; a pack whose source says nothing stores no details.
    let details: Vec<Option<String>> = file
        .requirements
        .iter()
        .map(|requirement| {
            if requirement.details.is_empty() {
                None
            } else {
                serde_json::to_string(&requirement.details).ok()
            }
        })
        .collect();
    sqlx::query(
        "INSERT INTO framework_pack_requirements
            (workspace_id, pack_id, position, identifier, title, parent_identifier, description,
             section, details)
         SELECT $1, $2, entry.position, entry.identifier, entry.title, entry.parent,
                entry.description, entry.section, entry.details::jsonb
         FROM UNNEST($3::integer[], $4::text[], $5::text[], $6::text[], $7::text[], $8::boolean[],
                     $9::text[])
           AS entry(position, identifier, title, parent, description, section, details)",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&positions)
    .bind(&identifiers)
    .bind(&titles)
    .bind(&parents)
    .bind(&descriptions)
    .bind(&sections)
    .bind(&details)
    .execute(connection)
    .await
    .map_err(database_input)?;
    Ok(true)
}

pub(super) async fn record_activation(
    connection: &mut PgConnection,
    member: &Member,
    pack_id: i64,
    active: bool,
    request_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO framework_pack_activations
            (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&member.workspace_id)
    .bind(pack_id)
    .bind(active)
    .bind(&member.member_id)
    .bind(request_id)
    .execute(&mut *connection)
    .await
    .map_err(database_input)?;
    let name = sqlx::query_scalar::<_, String>(
        "SELECT name FROM framework_packs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(pack_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    crate::program_activity::program_record(
        connection,
        member,
        if active {
            "framework_activated"
        } else {
            "framework_deactivated"
        },
        crate::program_activity::ProgramRecord::Framework {
            id: pack_id.to_string(),
            display_name: &name,
        },
    )
    .await
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SetActivation {
    #[serde(flatten)]
    binding: WriteBinding,
    active: bool,
}

#[utoipa::path(
    post, path = "/api/framework-packs/{origin}/{framework}/{edition}/activation",
    operation_id = "setFrameworkPackActivation",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    request_body = SetActivation,
    responses(
        (status = 200, description = "Activation state after the request; mappings are kept when a pack is deactivated", body = PackResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "Request ID already used for a different change", body = ApiError),
        (status = 500, description = "The activation could not be recorded", body = ApiError)
    )
)]
pub async fn set_activation(
    State(state): State<AppState>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<SetActivation>, JsonRejection>,
) -> Result<(StatusCode, Json<PackResponse>), AppError> {
    let window = window.map(|Extension(window)| window);
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let request_id = &input.binding.request_id;
    let replay = sqlx::query_as::<_, (Origin, String, String, bool)>(
        "SELECT p.origin, p.framework, p.edition, a.active
         FROM framework_pack_activations a
         JOIN framework_packs p ON (p.workspace_id, p.id) = (a.workspace_id, a.pack_id)
         WHERE a.workspace_id = $1 AND a.recorded_by_member_id = $2 AND a.request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if let Some((origin, framework, edition, active)) = replay {
        if (origin, framework, edition, active)
            != (
                path.origin,
                path.framework.clone(),
                path.edition.clone(),
                input.active,
            )
        {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        return finish(tx, member, &path, StatusCode::OK, window).await;
    }

    let token_write = crate::route_guard::record_writes::is_token_write();
    let changed = activate(
        &mut tx,
        &member,
        &path,
        input.active,
        request_id,
        token_write,
    )
    .await?;
    if token_write {
        tokens::finish_activation(&mut tx, &member, &path, input.active, changed).await?;
    }
    finish(tx, member, &path, StatusCode::OK, window).await
}

async fn activate(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    active: bool,
    request_id: &str,
    token_write: bool,
) -> Result<bool, AppError> {
    let mut pack = recorded_pack(connection, member, path, true).await?;
    if token_write && pack.as_ref().is_some_and(|row| row.superseded) {
        return Err(not_found());
    }
    if pack.is_none() && active && path.origin == Origin::Shipped {
        let shipped = catalogue::find(&path.framework, &path.edition).ok_or_else(not_found)?;
        insert_pack(connection, member, path, shipped, request_id).await?;
        pack = recorded_pack(connection, member, path, true).await?;
    }
    match pack {
        Some(pack) if pack.active != active => {
            record_activation(connection, member, pack.id, active, request_id).await?;
            return Ok(true);
        }
        Some(_) => {}
        // Deactivating a shipped pack this workspace never activated changes nothing.
        None if path.origin == Origin::Shipped
            && catalogue::find(&path.framework, &path.edition).is_some() => {}
        None => return Err(not_found()),
    }
    Ok(false)
}
