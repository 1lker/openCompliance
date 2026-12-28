//! Framework packs: versioned requirement lists a workspace activates and maps controls to.

use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, ErrorCode,
    access::Member,
    errors::{conflict, database_unavailable, forbidden, invalid, not_found},
    valid_id,
};

pub use open_compliance_parsers::framework_packs::{catalogue, format, publisher};

pub mod applicability;
pub mod control_tests;
pub mod crosswalks;
pub mod editions;
pub mod editor;
pub mod families;
pub mod gaps;
pub mod kept_figures;
pub mod levels;
pub mod packs;
pub mod past_tests;
pub mod readiness;
pub mod suggestions;

/// SQL: the requirement aliased `r` is a section, a heading over child requirements that
/// controls cannot be mapped to: the pack marked it so, or left it unmarked and it is the parent
/// of another requirement. [`format::ValidPack::mappable`] applies the same rule to a pack file.
pub const REQUIREMENT_IS_SECTION: &str = "COALESCE(r.section, EXISTS (
             SELECT 1 FROM framework_pack_requirements child
             WHERE (child.workspace_id, child.pack_id, child.parent_identifier) = (r.workspace_id, r.pack_id, r.identifier)
         ))";

/// SQL: [`REQUIREMENT_IS_SECTION`] as the pack stood before `before` (a `timestamptz` expression;
/// as it stands now when it is null). A requirement that a later release divided was one that
/// controls mapped to until then.
pub(crate) fn requirement_was_section(before: &str) -> String {
    format!(
        "COALESCE(r.section, EXISTS (
             SELECT 1 FROM framework_pack_requirements child
             WHERE (child.workspace_id, child.pack_id, child.parent_identifier) = (r.workspace_id, r.pack_id, r.identifier)
               AND ({before} IS NULL OR child.added_at IS NULL OR child.added_at < {before})
         ))"
    )
}

/// Whether section `identifier` of a pack shows where the requirements inside it stand together. The
/// clauses of ISO/IEC 27001 were judged themselves before a release divided them.
fn section_sums_up(path: &PackPath, identifier: &str) -> bool {
    path.origin == Origin::Shipped
        && path.framework == "iso-iec-27001"
        && !identifier.starts_with('A')
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize, sqlx::Type, ToSchema)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "framework_pack_origin", rename_all = "snake_case")]
pub enum Origin {
    /// Shipped with the product as an official edition's identifiers.
    Shipped,
    /// Imported by an operator; never presented as an official edition.
    Custom,
}

/// Request binding shared by every pack write.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct WriteBinding {
    workspace_id: String,
    member_id: String,
    pub(crate) request_id: String,
}

impl WriteBinding {
    pub(crate) fn authorize(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(forbidden(ErrorCode::SessionBindingMismatch));
        }
        if !valid_id(&self.request_id) {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Identifies one pack version from the route.
#[derive(Deserialize)]
pub struct PackPath {
    origin: Origin,
    framework: String,
    edition: String,
}

#[derive(Clone, sqlx::FromRow)]
struct PackRow {
    superseded: bool,
    id: i64,
    active: bool,
}

/// Locks and returns the workspace's recorded copy of a pack, if any.
async fn recorded_pack(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    lock: bool,
) -> Result<Option<PackRow>, AppError> {
    let lock = if lock { "FOR UPDATE OF p" } else { "" };
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.id, p.superseded, COALESCE(latest.active, false) AS active
         FROM framework_packs p
         LEFT JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON TRUE
         WHERE p.workspace_id = $1 AND p.origin = $2 AND p.framework = $3 AND p.edition = $4
         {lock}"
    )))
    .bind(&member.workspace_id)
    .bind(path.origin)
    .bind(&path.framework)
    .bind(&path.edition)
    .fetch_optional(connection)
    .await
    .map_err(database_unavailable)
}

/// The pack must be recorded and currently active.
async fn active_pack(
    connection: &mut PgConnection,
    member: &Member,
    path: &PackPath,
    lock: bool,
) -> Result<PackRow, AppError> {
    let pack = recorded_pack(connection, member, path, lock).await?;
    match pack {
        Some(pack) if pack.active => Ok(pack),
        Some(_) => Err(conflict(ErrorCode::PackInactive)),
        None if path.origin == Origin::Shipped
            && catalogue::find(&path.framework, &path.edition).is_some() =>
        {
            Err(conflict(ErrorCode::PackInactive))
        }
        None => Err(not_found()),
    }
}

/// A framework the workspace works with now, for a feature outside this module that exports it.
pub struct ActivePack {
    pub id: i64,
    pub name: String,
    pub framework: String,
    pub edition: String,
}

/// The active framework `path` names, or the refusal its own screens give.
pub async fn require_active_pack(
    connection: &mut PgConnection,
    member: &Member,
    path: PackPath,
) -> Result<ActivePack, AppError> {
    let pack = active_pack(connection, member, &path, false).await?;
    let name = sqlx::query_scalar::<_, String>(
        "SELECT name FROM framework_packs WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(pack.id)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(ActivePack {
        id: pack.id,
        name,
        framework: path.framework,
        edition: path.edition,
    })
}
