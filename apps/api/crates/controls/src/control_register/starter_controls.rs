//! Starting a program from the starter control library or an imported control list.

use chrono::{Months, NaiveDate};
use open_compliance_core::canonical_json::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{
    Applicability, ControlActivity, ControlDefinition, evidence_schedule::EvidenceSchedule,
    insert_control, record_activity,
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member},
    errors,
    framework_packs::REQUIREMENT_IS_SECTION,
};

pub mod adoption;
pub mod import;
pub mod library;
pub mod updates;

/// Startup checks for starter controls: the shipped library and evidence item set must be valid,
/// and the import size setting, when present, must be usable.
pub fn configure() -> std::io::Result<Option<import::ImportBodyLimit>> {
    library::require_valid()?;
    super::starter_risks::require_valid()?;
    super::responsibilities::require_valid()?;
    super::evidence_items::shipped::require_valid()?;
    super::audit_request_lists::require_valid()?;
    import::configure()
}

/// A framework pack edition named in a request.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PackRef {
    framework: String,
    edition: String,
}

/// An active pack in the workspace that controls can be mapped to.
#[derive(Clone, FromRow)]
pub(crate) struct ActivePack {
    pub(crate) id: i64,
    origin: crate::framework_packs::Origin,
    framework: String,
    edition: String,
    /// Free-text citation framework the pack resolves, for Statement of Applicability citations.
    legacy_framework: Option<String>,
}

/// Every pack currently active in the workspace, shipped and custom. An edition that another one
/// replaced is read-only and takes no mapping.
pub(crate) async fn active_packs(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<Vec<ActivePack>, AppError> {
    sqlx::query_as(
        "SELECT p.id, p.origin, p.framework, p.edition, p.legacy_framework::text AS legacy_framework
         FROM framework_packs p
         JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON latest.active
         WHERE p.workspace_id = $1 AND NOT p.superseded
         ORDER BY p.id",
    )
    .bind(&member.workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Today's calendar day in UTC on the database clock.
async fn today(connection: &mut PgConnection) -> Result<NaiveDate, AppError> {
    sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// A new control's definition: applicable, owned by `owner`, first review one interval from
/// today, evidenced as `evidence` says.
fn definition(
    title: &str,
    objective: &str,
    scope: &str,
    owner: &str,
    today: NaiveDate,
    interval: library::ReviewInterval,
    evidence: EvidenceSchedule,
) -> Result<ControlDefinition, AppError> {
    let mut definition = ControlDefinition {
        title: title.to_owned(),
        objective: objective.to_owned(),
        scope: scope.to_owned(),
        owner_member_id: owner.to_owned(),
        applicability: Applicability::Applicable,
        applicability_rationale: None,
        next_review_on: today
            .checked_add_months(Months::new(interval.months()))
            .ok_or_else(super::invalid)?,
        evidence,
    };
    definition.normalize()?;
    Ok(definition)
}

/// The owner every new control gets must be a member who may own a control.
async fn require_owner(
    connection: &mut PgConnection,
    member: &Member,
    owner: &str,
) -> Result<(), AppError> {
    if !crate::valid_id(owner) {
        return Err(super::invalid());
    }
    access::require_admitted_member(
        connection,
        &member.workspace_id,
        owner,
        &super::CONTROL_OWNERS,
    )
    .await
}

/// Serializes adoptions and imports within one workspace without blocking other writers.
async fn lock_workspace(connection: &mut PgConnection, member: &Member) -> Result<(), AppError> {
    access::lock_workspace(connection, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)
}

pub(super) fn request_digest(value: &impl Serialize) -> String {
    let canonical = serde_json::to_vec(value).unwrap_or_default();
    sha256_hex(&canonical)
}

/// Records a new control at revision 1 with its activity event. The control reviews itself every
/// `interval`, the review interval its starter entry or imported row declares.
async fn create_control(
    connection: &mut PgConnection,
    member: &Member,
    definition: &ControlDefinition,
    request_id: &str,
    interval: library::ReviewInterval,
) -> Result<i64, AppError> {
    let months = i32::try_from(interval.months()).map_err(|_| super::invalid())?;
    let id = insert_control(connection, member, definition, request_id, Some(months))
        .await?
        .ok_or_else(|| errors::conflict(ErrorCode::RequestIdReused))?;
    record_activity(connection, member, id, 1, ControlActivity::Created).await?;
    Ok(id)
}

/// Maps a control revision to requirements of an active pack.
pub(crate) async fn map_requirements(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    revision: i32,
    pack: &ActivePack,
    codes: &[String],
    request_prefix: &str,
) -> Result<(), AppError> {
    if codes.is_empty() {
        return Ok(());
    }
    // Every code must name a requirement controls can be mapped to (not a section) in the
    // workspace's copy of the pack; mappings that already exist are kept.
    let mappable = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = ANY($3)
           AND NOT {REQUIREMENT_IS_SECTION}"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(codes)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if mappable != codes.len() as i64 {
        return Err(errors::conflict(ErrorCode::RequirementUnavailable));
    }
    sqlx::query(
        "INSERT INTO framework_requirement_mappings
            (workspace_id, requirement_id, control_id, control_revision, mapped_by_member_id, request_id)
         SELECT r.workspace_id, r.id, $3, $4, $5, $6 || ':' || r.identifier
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = ANY($7)
         ON CONFLICT (workspace_id, requirement_id, control_id)
         DO UPDATE SET unmapped_at = NULL, unmapped_by_member_id = NULL
         WHERE framework_requirement_mappings.unmapped_at IS NOT NULL",
    )
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(control_id)
    .bind(revision)
    .bind(&member.member_id)
    .bind(request_prefix)
    .bind(codes)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Maps a control revision to requirements of an active pack, and records the matching
/// framework citations where the pack resolves free-text citations.
async fn map_and_cite_requirements(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    revision: i32,
    pack: &ActivePack,
    codes: &[String],
    request_prefix: &str,
) -> Result<(), AppError> {
    map_requirements(
        connection,
        member,
        control_id,
        revision,
        pack,
        codes,
        request_prefix,
    )
    .await?;
    if !codes.is_empty() && pack.legacy_framework.is_some() {
        sqlx::query(
            "INSERT INTO control_framework_references
                (workspace_id, control_id, control_revision, framework, edition, reference_code, mapped_by_member_id)
             SELECT $1, $2, $3, p.legacy_framework, p.edition, upper(code), $5
             FROM framework_packs p, UNNEST($6::text[]) AS code
             WHERE p.workspace_id = $1 AND p.id = $4
             ON CONFLICT DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(revision)
        .bind(pack.id)
        .bind(&member.member_id)
        .bind(codes)
        .execute(connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}
