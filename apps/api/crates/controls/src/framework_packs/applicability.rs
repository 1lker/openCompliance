//! Whether one requirement of a framework applies to the workspace. A member who approves and manages
//! the program can decide, with a reason, that it does not. It then leaves the framework's figure and
//! everything that asks for work on it, is never counted as met, and stays listed with the reason,
//! the person and the day. Every decision is kept, and taking one back is a decision too.
//!
//! Annex A of ISO/IEC 27001 is decided in the Statement of Applicability instead: what its newest
//! approved version leaves out does not apply. The numbered clauses of the ISO management system
//! standards always apply, because the standards let nobody leave them out.
//!
//! Every surface reads the same rule: `requirements_left_out` in the database, through
//! [`REQUIREMENT_APPLIES`] or [`left_out`]. It also leaves out the requirements outside the level
//! chosen for their framework ([`super::levels`]), which nobody decided one by one.

use std::collections::{HashMap, HashSet};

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
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Origin, PackPath, REQUIREMENT_IS_SECTION, active_pack, catalogue::RequiredPolicyItem,
    families::SHIPPED_FAMILIES,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    access::Member,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    limits::TEXT_MAX,
    people::{NamesPeople, PersonRef, person_json},
    program_activity::{self, ProgramRecord},
    validation,
};

/// SQL: the requirement aliased `r` applies to the workspace `$1` today, at the level it chose.
pub const REQUIREMENT_APPLIES: &str =
    "r.id NOT IN (SELECT requirement_id FROM requirements_left_out($1, NULL))";

/// The framework whose Annex A the Statement of Applicability decides.
const ISO27001: &str = "iso-iec-27001";
/// ISO management system standards whose numbered clauses nobody can leave out.
const ISO_MANAGEMENT_SYSTEMS: [&str; 4] = [ISO27001, "iso-iec-27701", "iso-iec-42001", "iso-22301"];
/// How the identifiers of the annexes of those standards begin; the clauses begin with their number.
const ANNEX: char = 'A';

/// One decision about whether a requirement applies.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RequirementApplicabilityDecision)]
pub(crate) struct Decision {
    /// False when the requirement was marked as not applicable, true when that was taken back.
    applies: bool,
    /// Why; absent when a decision was taken back, or the approved statement gives none.
    #[schema(required = true)]
    reason: Option<String>,
    decided_by: PersonRef,
    decided_at: DateTime<Utc>,
}

/// What was decided about a requirement, newest first.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RequirementApplicability)]
pub struct Applicability {
    pub(crate) not_applicable: bool,
    /// Whether the approved Statement of Applicability decides it, and not this page.
    in_statement: bool,
    decisions: Vec<Decision>,
}

/// The requirements decided as not applicable, from the records made before `before`.
pub(super) async fn left_out(
    connection: &mut PgConnection,
    workspace: &str,
    before: Option<DateTime<Utc>>,
) -> Result<HashSet<i64>, AppError> {
    let ids: Vec<i64> =
        sqlx::query_scalar("SELECT requirement_id FROM requirements_not_applicable($1, $2)")
            .bind(workspace)
            .bind(before)
            .fetch_all(connection)
            .await
            .map_err(database_unavailable)?;
    Ok(ids.into_iter().collect())
}

/// The requirements of shipped frameworks that do not apply today, by framework, edition and
/// identifier, for a reader of the shipped lists of required policies.
pub struct LeftOutOfShipped(HashSet<(String, String, String)>);

impl LeftOutOfShipped {
    pub async fn read(connection: &mut PgConnection, workspace: &str) -> Result<Self, AppError> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT p.framework, p.edition, r.identifier
             FROM requirements_left_out($1, NULL) excluded
             JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = ($1, excluded.requirement_id)
             JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
             WHERE p.origin = 'shipped'",
        )
        .bind(workspace)
        .fetch_all(connection)
        .await
        .map_err(database_unavailable)?;
        Ok(Self(rows.into_iter().collect()))
    }

    pub(crate) fn contains(&self, framework: &str, edition: &str, identifier: &str) -> bool {
        !self.0.is_empty()
            && self.0.contains(&(
                framework.to_owned(),
                edition.to_owned(),
                identifier.to_owned(),
            ))
    }

    /// The requirements that need the policy `item` and apply; `None` when none of them does, so
    /// the framework does not ask this workspace for the policy.
    pub fn needing(
        &self,
        framework: &str,
        edition: &str,
        item: &'static RequiredPolicyItem,
    ) -> Option<Vec<&'static str>> {
        let applying: Vec<&'static str> = item
            .requirements
            .iter()
            .map(String::as_str)
            .filter(|identifier| !self.contains(framework, edition, identifier))
            .collect();
        (item.requirements.is_empty() || !applying.is_empty()).then_some(applying)
    }
}

#[derive(FromRow)]
struct DecisionRow {
    requirement_id: i64,
    in_statement: bool,
    applies: bool,
    reason: Option<String>,
    decided_by: DbJson<PersonRef>,
    decided_at: DateTime<Utc>,
}

/// What was decided about the requirements of `pack`, by requirement; the others always applied.
pub(crate) async fn of_pack(
    connection: &mut PgConnection,
    workspace: &str,
    pack: i64,
) -> Result<HashMap<i64, Applicability>, AppError> {
    let rows: Vec<DecisionRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT decided.requirement_id, decided.in_statement, decided.applies, decided.reason,
                {decided_by} AS decided_by, decided.decided_at
         FROM (
             SELECT requirement_id, true AS in_statement, false AS applies, reason, decided_by_member_id,
                    decided_at, 0::bigint AS id
             FROM requirements_not_applicable($1, NULL) WHERE in_statement
             UNION ALL
             SELECT requirement_id, false, applies, reason, decided_by_member_id, decided_at, id
             FROM requirement_applicability_decisions WHERE workspace_id = $1
         ) decided
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = ($1, decided.requirement_id)
         WHERE r.pack_id = $2
         ORDER BY decided.requirement_id, decided.in_statement DESC, decided.id DESC",
        decided_by = person_json("$1", "decided.decided_by_member_id"),
    )))
    .bind(workspace)
    .bind(pack)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    let mut found: HashMap<i64, Applicability> = HashMap::new();
    for row in rows {
        found
            .entry(row.requirement_id)
            // The newest decision comes first and is the one that counts.
            .or_insert_with(|| Applicability {
                not_applicable: !row.applies,
                in_statement: row.in_statement,
                decisions: Vec::new(),
            })
            .decisions
            .push(Decision {
                applies: row.applies,
                reason: row.reason,
                decided_by: row.decided_by.0,
                decided_at: row.decided_at,
            });
    }
    Ok(found)
}

/// A requirement that does not apply, as an export or an audit lists it.
#[derive(Clone, Debug, FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NotApplicableRequirement {
    pub framework: String,
    pub identifier: String,
    pub title: String,
    #[schema(required = true)]
    pub reason: Option<String>,
    #[sqlx(json)]
    pub decided_by: PersonRef,
    pub decided_at: DateTime<Utc>,
    /// Decided in the approved Statement of Applicability.
    #[serde(skip)]
    pub in_statement: bool,
}

impl NamesPeople for NotApplicableRequirement {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.decided_by]
    }
}

/// The requirements of `packs` that do not apply, in pack order, from the records made before `before`.
pub async fn listed(
    connection: &mut PgConnection,
    workspace: &str,
    packs: &[i64],
    before: Option<DateTime<Utc>>,
) -> Result<Vec<NotApplicableRequirement>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.name AS framework, r.identifier, r.title, excluded.reason, {decided_by} AS decided_by,
                excluded.decided_at, excluded.in_statement
         FROM requirements_not_applicable($1, $3) excluded
         JOIN framework_pack_requirements r ON (r.workspace_id, r.id) = ($1, excluded.requirement_id)
         JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE r.pack_id = ANY($2) AND NOT {REQUIREMENT_IS_SECTION}
         ORDER BY p.id, r.position",
        decided_by = person_json("$1", "excluded.decided_by_member_id"),
    )))
    .bind(workspace)
    .bind(packs)
    .bind(before)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)
}

/// What an audit says about the requirements of its framework that do not apply.
#[derive(Clone, Debug, Default)]
pub struct AuditedApplicability {
    /// Those decided one by one, each with its reason.
    pub requirements: Vec<NotApplicableRequirement>,
    /// How many the approved Statement of Applicability excludes. The statement is an audit record of
    /// its own and gives the reasons.
    pub excluded_in_statement: u32,
}

/// The requirements that do not apply in an audit judged against the pack `framework` and `edition`,
/// from the records made before `before`. The audit's own framework counts whether or not it is
/// active; an audit of one part of a framework that ships in parts also lists the parts active then.
pub async fn for_audit(
    connection: &mut PgConnection,
    workspace: &str,
    origin: Origin,
    framework: &str,
    edition: &str,
    before: Option<DateTime<Utc>>,
) -> Result<AuditedApplicability, AppError> {
    let parts: Vec<&str> = SHIPPED_FAMILIES
        .iter()
        .find(|family| origin == Origin::Shipped && family.parts.contains(&framework))
        .map_or_else(|| vec![framework], |family| family.parts.to_vec());
    let packs: Vec<i64> = sqlx::query_scalar(
        "SELECT p.id FROM framework_packs p
         WHERE p.workspace_id = $1 AND p.origin = $2 AND p.framework = ANY($3) AND p.edition = $4
           AND (p.framework = $5
                OR COALESCE((SELECT a.active FROM framework_pack_activations a
                             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                               AND ($6::timestamptz IS NULL OR a.recorded_at < $6)
                             ORDER BY a.id DESC LIMIT 1), false))",
    )
    .bind(workspace)
    .bind(origin)
    .bind(parts)
    .bind(edition)
    .bind(framework)
    .bind(before)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let (excluded, requirements): (Vec<_>, Vec<_>) = listed(connection, workspace, &packs, before)
        .await?
        .into_iter()
        .partition(|requirement| requirement.in_statement);
    Ok(AuditedApplicability {
        requirements,
        excluded_in_statement: u32::try_from(excluded.len()).unwrap_or(u32::MAX),
    })
}

/// Keeps the decisions about requirements that a later edition carries over unchanged, with who decided
/// them and when. Those are the ones named in `unchanged`, or without it the ones with the same
/// identifier and title. A decision somebody already made in the later edition stands.
pub(super) async fn carry_over(
    connection: &mut PgConnection,
    workspace: &str,
    earlier_pack: i64,
    later_pack: i64,
    unchanged: Option<&[&str]>,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO requirement_applicability_decisions
             (workspace_id, requirement_id, applies, reason, decided_by_member_id, decided_at)
         SELECT $1, current.id, false, excluded.reason, excluded.decided_by_member_id, excluded.decided_at
         FROM requirements_not_applicable($1, NULL) excluded
         JOIN framework_pack_requirements earlier
           ON (earlier.workspace_id, earlier.id) = ($1, excluded.requirement_id)
         JOIN framework_pack_requirements current
           ON (current.workspace_id, current.pack_id, current.identifier) = ($1, $3, earlier.identifier)
          AND CASE WHEN $4::text[] IS NULL THEN current.title = earlier.title
                   ELSE current.identifier = ANY($4) END
         WHERE earlier.pack_id = $2 AND NOT excluded.in_statement
           AND NOT EXISTS (SELECT 1 FROM requirement_applicability_decisions own
                           WHERE (own.workspace_id, own.requirement_id) = ($1, current.id))",
    )
    .bind(workspace)
    .bind(earlier_pack)
    .bind(later_pack)
    .bind(unchanged)
    .execute(connection)
    .await
    .map_err(database_input)?;
    Ok(())
}

/// Why this page cannot leave `identifier` out, if it cannot.
pub(super) fn refusal(path: &PackPath, identifier: &str) -> Option<ErrorCode> {
    let framework = path.framework.as_str();
    if path.origin != Origin::Shipped || !ISO_MANAGEMENT_SYSTEMS.contains(&framework) {
        None
    } else if !identifier.starts_with(ANNEX) {
        Some(ErrorCode::RequirementAlwaysApplies)
    } else {
        (framework == ISO27001).then_some(ErrorCode::RequirementInStatement)
    }
}

#[derive(Deserialize)]
pub struct RequirementPath {
    origin: Origin,
    framework: String,
    edition: String,
    identifier: String,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = DecideRequirementApplicability)]
pub struct Decide {
    applies: bool,
    /// Why the requirement does not apply. Needed unless `applies` is true.
    #[schema(min_length = 1, max_length = 2000)]
    reason: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct RequirementApplicabilityResponse {
    access: Member,
    applicability: Applicability,
}

#[utoipa::path(
    put,
    path = "/api/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/applicability",
    operation_id = "decideRequirementApplicability",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("identifier" = String, Path, description = "Requirement identifier")
    ),
    request_body = Decide,
    responses(
        (status = 200, description = "Saved; a requirement that does not apply leaves the framework's figure at once and never counts as met", body = RequirementApplicabilityResponse),
        (status = 400, description = "The reason is missing or too long", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management and approval capabilities, origin or session binding refused", body = ApiError),
        (status = 404, description = "Pack or requirement unavailable in this scope", body = ApiError),
        (status = 409, description = "Pack inactive or superseded, the requirement is a section, a clause of an ISO management system standard (`requirement_always_applies`), or an Annex A control of ISO/IEC 27001 (`requirement_in_statement`)", body = ApiError),
        (status = 500, description = "The decision could not be saved", body = ApiError)
    )
)]
pub async fn decide(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<RequirementPath>, PathRejection>,
    payload: Result<Json<Decide>, JsonRejection>,
) -> Result<Json<RequirementApplicabilityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(RequirementPath {
        origin,
        framework,
        edition,
        identifier,
    }) = path.map_err(|_| not_found())?;
    let Json(input) = payload.map_err(|_| invalid())?;
    // PostgreSQL text holds no NUL byte: such a path names nothing that exists.
    if [&framework, &edition, &identifier]
        .iter()
        .any(|part| part.contains('\0'))
    {
        return Err(not_found());
    }
    let reason = validation::optional_text(input.reason.as_deref(), TEXT_MAX)?;
    if !input.applies && reason.is_none() {
        return Err(invalid());
    }
    let path = PackPath {
        origin,
        framework,
        edition,
    };
    // The pack row stays locked, so two members deciding at once run one after the other.
    let pack = active_pack(&mut tx, &member, &path, true).await?;
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }
    let (requirement, section, pack_name) =
        sqlx::query_as::<_, (i64, bool, String)>(sqlx::AssertSqlSafe(format!(
            "SELECT r.id, {REQUIREMENT_IS_SECTION}, p.name FROM framework_pack_requirements r
             JOIN framework_packs p ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
             WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = $3"
        )))
        .bind(&member.workspace_id)
        .bind(pack.id)
        .bind(&identifier)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable)?
        .ok_or_else(not_found)?;
    if section {
        return Err(conflict(ErrorCode::RequirementIsSection));
    }
    if let Some(code) = refusal(&path, &identifier) {
        return Err(conflict(code));
    }
    let applied = !left_out(&mut tx, &member.workspace_id, None)
        .await?
        .contains(&requirement);
    if input.applies != applied {
        sqlx::query(
            "INSERT INTO requirement_applicability_decisions
                 (workspace_id, requirement_id, applies, reason, decided_by_member_id)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&member.workspace_id)
        .bind(requirement)
        .bind(input.applies)
        .bind(&reason)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        program_activity::program_record(
            &mut tx,
            &member,
            if input.applies {
                "framework_requirement_applicable_again"
            } else {
                "framework_requirement_not_applicable"
            },
            ProgramRecord::Framework {
                id: pack.id.to_string(),
                display_name: &format!("{pack_name} {identifier}"),
            },
        )
        .await?;
    }
    let applicability = of_pack(&mut tx, &member.workspace_id, pack.id)
        .await?
        .remove(&requirement)
        .unwrap_or(Applicability {
            not_applicable: false,
            in_statement: false,
            decisions: Vec::new(),
        });
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(RequirementApplicabilityResponse {
        access: member,
        applicability,
    }))
}
