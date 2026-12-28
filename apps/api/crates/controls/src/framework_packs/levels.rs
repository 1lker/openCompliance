//! The level of a framework the workspace works towards, such as the moderate baseline of NIST SP
//! 800-53 or Level 2 of CMMC. Once a member who approves and manages the program has chosen one, the
//! requirements outside it leave the framework's figure and everything that asks for work on it.
//! They stay listed as outside the level. Every choice is kept with who made it and when.
//!
//! Only frameworks whose own text sorts its requirements into levels an organisation works towards
//! offer one. A requirement the framework gives no level always counts.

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
use sqlx::{FromRow, PgConnection};
use utoipa::ToSchema;

use super::{Origin, PackPath, REQUIREMENT_IS_SECTION, active_pack};
use crate::{
    ApiError, AppError, AppState, ErrorCode, access,
    access::Member,
    errors::{conflict, database_input, database_unavailable, invalid, not_found},
    people::{NamesPeople, PersonRef, person_json},
    program_activity::{self, ProgramRecord},
};

/// The mark of the controls NIST SP 800-53B adds for privacy, beside any of the three baselines.
const PRIVACY: &str = "privacy";

/// One level of a framework.
struct Level {
    id: &'static str,
    /// Its name in an export, as the framework writes it.
    name: &'static str,
    /// The marks of the requirements that belong to it.
    accepts: &'static [&'static str],
}

const fn level(id: &'static str, name: &'static str, accepts: &'static [&'static str]) -> Level {
    Level { id, name, accepts }
}

/// A framework whose requirements are sorted into levels, lowest first.
struct Levelled {
    origin: Origin,
    framework: &'static str,
    levels: &'static [Level],
    /// Whether the privacy baseline can be added to a level.
    offers_privacy: bool,
}

const LEVELLED: &[Levelled] = &[
    Levelled {
        origin: Origin::Shipped,
        framework: "nist-sp-800-53",
        levels: &[
            level("low", "Low baseline", &["low"]),
            level("moderate", "Moderate baseline", &["moderate"]),
            level("high", "High baseline", &["high"]),
        ],
        offers_privacy: true,
    },
    Levelled {
        origin: Origin::Shipped,
        framework: "cmmc",
        levels: &[
            level("L1", "Level 1", &["L1"]),
            // The 110 requirements of Level 2 restate the 15 of Level 1.
            level("L2", "Level 2", &["L2"]),
            level("L3", "Level 3", &["L2", "L3"]),
        ],
        offers_privacy: false,
    },
    Levelled {
        origin: Origin::Shipped,
        framework: "fedramp",
        levels: &[
            level("A", "Class A", &["A"]),
            level("B", "Class B", &["B"]),
            level("C", "Class C", &["C"]),
            level("D", "Class D", &["D"]),
        ],
        offers_privacy: false,
    },
    Levelled {
        origin: Origin::Shipped,
        framework: "au-essential-eight",
        levels: &[
            level("ML1", "Maturity Level One", &["ML1"]),
            level("ML2", "Maturity Level Two", &["ML2"]),
            level("ML3", "Maturity Level Three", &["ML3"]),
        ],
        offers_privacy: false,
    },
    Levelled {
        origin: Origin::Shipped,
        framework: "tr-big-rehberi",
        levels: &[
            // A higher level adds its measures to those below it.
            level("1", "Level 1", &["1"]),
            level("2", "Level 2", &["1", "2"]),
            level("3", "Level 3", &["1", "2", "3"]),
        ],
        offers_privacy: false,
    },
    Levelled {
        origin: Origin::Custom,
        framework: "cis-controls",
        levels: &[
            level("IG1", "Implementation Group 1", &["IG1"]),
            level("IG2", "Implementation Group 2", &["IG2"]),
            level("IG3", "Implementation Group 3", &["IG3"]),
        ],
        offers_privacy: false,
    },
];

fn levelled(origin: Origin, framework: &str) -> Option<&'static Levelled> {
    LEVELLED
        .iter()
        .find(|entry| entry.origin == origin && entry.framework == framework)
}

fn is_false(value: &bool) -> bool {
    !value
}

/// The level a framework's figure counts.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkLevel {
    /// As the framework marks it: `moderate`, `L2`, `B`, `ML1`, `2` or `IG1`.
    pub level: String,
    /// The privacy baseline of NIST SP 800-53 counts too.
    #[serde(default, skip_serializing_if = "is_false")]
    #[schema(required = false)]
    pub with_privacy: bool,
}

/// The level in force, as an audit or an export names it.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ChosenLevel {
    /// The framework it belongs to.
    pub framework: String,
    #[serde(flatten)]
    pub level: FrameworkLevel,
    /// The level's name, as the framework writes it.
    pub name: String,
    pub chosen_by: PersonRef,
    pub chosen_at: DateTime<Utc>,
}

impl NamesPeople for ChosenLevel {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.chosen_by]
    }
}

/// The level in force for an audit, with what it leaves out.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AuditedLevel {
    #[serde(flatten)]
    pub chosen: ChosenLevel,
    /// Requirements outside the level, without those decided as not applicable: the figure's count.
    pub outside_level: i64,
}

impl NamesPeople for AuditedLevel {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        self.chosen.people()
    }
}

/// A level that can be chosen, with the requirements it counts.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LevelOption {
    level: String,
    requirement_count: usize,
    /// With the privacy baseline added, where the framework has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    with_privacy_count: Option<usize>,
}

/// The levels of a framework and the one in force.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FrameworkLevels {
    /// Lowest first.
    options: Vec<LevelOption>,
    /// Requirements counted when no level is chosen.
    requirement_count: usize,
    /// Absent while every requirement counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    chosen: Option<ChosenLevel>,
}

#[derive(FromRow)]
struct ChoiceRow {
    pack_id: i64,
    origin: Origin,
    framework: String,
    pack_name: String,
    level: String,
    with_privacy: bool,
    #[sqlx(json)]
    chosen_by: PersonRef,
    chosen_at: DateTime<Utc>,
}

/// The level in force for each of `packs` that has one, by the choices made before `before`.
pub async fn chosen(
    connection: &mut PgConnection,
    workspace: &str,
    packs: &[i64],
    before: Option<DateTime<Utc>>,
) -> Result<HashMap<i64, ChosenLevel>, AppError> {
    let rows: Vec<ChoiceRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT latest.pack_id, p.origin, p.framework, p.name AS pack_name, latest.level, latest.with_privacy,
                {chosen_by} AS chosen_by, latest.chosen_at
         FROM (
             SELECT DISTINCT ON (choice.pack_id) choice.*
             FROM framework_level_choices choice
             WHERE choice.workspace_id = $1 AND choice.pack_id = ANY($2)
               AND ($3::timestamptz IS NULL OR choice.chosen_at < $3)
             ORDER BY choice.pack_id, choice.id DESC
         ) latest
         JOIN framework_packs p ON (p.workspace_id, p.id) = (latest.workspace_id, latest.pack_id)
         WHERE latest.level IS NOT NULL",
        chosen_by = person_json("$1", "latest.chosen_by_member_id"),
    )))
    .bind(workspace)
    .bind(packs)
    .bind(before)
    .fetch_all(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let name = levelled(row.origin, &row.framework)
                .and_then(|entry| entry.levels.iter().find(|level| level.id == row.level))
                .map_or(row.level.as_str(), |level| level.name);
            let name = if row.with_privacy {
                format!("{name} with the privacy baseline")
            } else {
                name.to_owned()
            };
            (
                row.pack_id,
                ChosenLevel {
                    framework: row.pack_name,
                    level: FrameworkLevel {
                        level: row.level,
                        with_privacy: row.with_privacy,
                    },
                    name,
                    chosen_by: row.chosen_by,
                    chosen_at: row.chosen_at,
                },
            )
        })
        .collect())
}

/// The requirements outside the level chosen for their framework, by the choices made before `before`.
pub(super) async fn outside(
    connection: &mut PgConnection,
    workspace: &str,
    before: Option<DateTime<Utc>>,
) -> Result<HashSet<i64>, AppError> {
    let ids: Vec<i64> =
        sqlx::query_scalar("SELECT requirement_id FROM requirements_outside_level($1, $2)")
            .bind(workspace)
            .bind(before)
            .fetch_all(connection)
            .await
            .map_err(database_unavailable)?;
    Ok(ids.into_iter().collect())
}

/// The levels of the framework at `path`; `None` when its requirements are not sorted into any.
pub(super) async fn of_pack(
    connection: &mut PgConnection,
    workspace: &str,
    path: &PackPath,
    pack: i64,
) -> Result<Option<FrameworkLevels>, AppError> {
    let Some(entry) = levelled(path.origin, &path.framework) else {
        return Ok(None);
    };
    // What a member decided does not apply counts at no level, so each count is the figure's own.
    let marks: Vec<Option<Vec<String>>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT requirement_level_marks(r.details) FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND NOT {REQUIREMENT_IS_SECTION}
           AND r.id NOT IN (SELECT requirement_id FROM requirements_not_applicable($1, NULL))"
    )))
    .bind(workspace)
    .bind(pack)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    // A framework of the workspace's own can carry the name without the marks.
    if marks.iter().all(Option::is_none) {
        return Ok(None);
    }
    let count = |level: &Level, with_privacy: bool| {
        marks
            .iter()
            .filter(|marks| {
                marks.as_ref().is_none_or(|marks| {
                    marks.iter().any(|mark| {
                        level.accepts.contains(&mark.as_str()) || (with_privacy && mark == PRIVACY)
                    })
                })
            })
            .count()
    };
    let chosen = chosen(connection, workspace, &[pack], None)
        .await?
        .remove(&pack);
    // A level without any requirement is offered only while it is the one in force.
    let options: Vec<LevelOption> = entry
        .levels
        .iter()
        .map(|level| LevelOption {
            level: level.id.to_owned(),
            requirement_count: count(level, false),
            with_privacy_count: entry.offers_privacy.then(|| count(level, true)),
        })
        .filter(|option| {
            option.requirement_count > 0
                || chosen
                    .as_ref()
                    .is_some_and(|chosen| chosen.level.level == option.level)
        })
        .collect();
    if options.is_empty() {
        return Ok(None);
    }
    Ok(Some(FrameworkLevels {
        options,
        requirement_count: marks.len(),
        chosen,
    }))
}

/// The level the pack `framework` and `edition` was worked towards just before `before` (today when it
/// is `None`), for an audit judged against it.
pub async fn for_audit(
    connection: &mut PgConnection,
    workspace: &str,
    origin: Origin,
    framework: &str,
    edition: &str,
    before: Option<DateTime<Utc>>,
) -> Result<Option<AuditedLevel>, AppError> {
    let pack: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM framework_packs
         WHERE workspace_id = $1 AND origin = $2 AND framework = $3 AND edition = $4",
    )
    .bind(workspace)
    .bind(origin)
    .bind(framework)
    .bind(edition)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let Some(pack) = pack else {
        return Ok(None);
    };
    let Some(chosen) = chosen(&mut *connection, workspace, &[pack], before)
        .await?
        .remove(&pack)
    else {
        return Ok(None);
    };
    let outside_level = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND NOT {REQUIREMENT_IS_SECTION}
           AND r.id IN (SELECT requirement_id FROM requirements_outside_level($1, $3))
           AND r.id NOT IN (SELECT requirement_id FROM requirements_not_applicable($1, $3))"
    )))
    .bind(workspace)
    .bind(pack)
    .bind(before)
    .fetch_one(connection)
    .await
    .map_err(database_unavailable)?;
    Ok(Some(AuditedLevel {
        chosen,
        outside_level,
    }))
}

/// Keeps the level chosen for the earlier edition of a framework in a later one, with who chose it and
/// when, unless somebody already chose for the later one. Answers whether that level ended instead: no
/// requirement of the later edition belongs to it, so every requirement counts there.
pub(super) async fn carry_over(
    connection: &mut PgConnection,
    workspace: &str,
    earlier_pack: i64,
    later_pack: i64,
) -> Result<bool, AppError> {
    let earlier: Option<(i64, Option<String>)> = sqlx::query_as(
        "SELECT choice.id, choice.level FROM framework_level_choices choice
         WHERE (choice.workspace_id, choice.pack_id) = ($1, $2)
           AND NOT EXISTS (SELECT 1 FROM framework_level_choices own
                           WHERE (own.workspace_id, own.pack_id) = ($1, $3))
         ORDER BY choice.id DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(earlier_pack)
    .bind(later_pack)
    .fetch_optional(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    let Some((choice, Some(_))) = earlier else {
        return Ok(false);
    };
    let kept = sqlx::query(
        "INSERT INTO framework_level_choices
             (workspace_id, pack_id, level, with_privacy, accepted, chosen_by_member_id, chosen_at)
         SELECT $1, $3, choice.level, choice.with_privacy, choice.accepted, choice.chosen_by_member_id,
                choice.chosen_at
         FROM framework_level_choices choice
         WHERE (choice.workspace_id, choice.id) = ($1, $2)
           AND EXISTS (SELECT 1 FROM framework_pack_requirements r
                       WHERE (r.workspace_id, r.pack_id) = ($1, $3)
                         AND requirement_level_marks(r.details) && choice.accepted)",
    )
    .bind(workspace)
    .bind(choice)
    .bind(later_pack)
    .execute(connection)
    .await
    .map_err(database_input)?;
    Ok(kept.rows_affected() == 0)
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[schema(as = ChooseFrameworkLevel)]
pub struct Choose {
    /// One of the framework's levels; absent or null to count every requirement.
    level: Option<String>,
    /// Adds the privacy baseline of NIST SP 800-53.
    #[serde(default)]
    #[schema(required = false)]
    with_privacy: bool,
}

#[derive(Serialize, ToSchema)]
pub struct FrameworkLevelResponse {
    access: Member,
    levels: FrameworkLevels,
}

#[utoipa::path(
    put,
    path = "/api/framework-packs/{origin}/{framework}/{edition}/level",
    operation_id = "chooseFrameworkLevel",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition")
    ),
    request_body = Choose,
    responses(
        (status = 200, description = "Saved; the framework's figure counts only the requirements of the level at once", body = FrameworkLevelResponse),
        (status = 400, description = "Not a level of this framework", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Program management and approval capabilities, origin or session binding refused", body = ApiError),
        (status = 404, description = "Pack unavailable in this scope", body = ApiError),
        (status = 409, description = "Pack inactive or superseded", body = ApiError),
        (status = 500, description = "The level could not be saved", body = ApiError)
    )
)]
pub async fn choose(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<PackPath>, PathRejection>,
    payload: Result<Json<Choose>, JsonRejection>,
) -> Result<Json<FrameworkLevelResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    let Json(input) = payload.map_err(|_| invalid())?;
    // The pack row stays locked, so two members choosing at once run one after the other.
    let pack = active_pack(&mut tx, &member, &path, true).await?;
    if pack.superseded {
        return Err(conflict(ErrorCode::PackSuperseded));
    }
    let workspace = &member.workspace_id;
    let offered = of_pack(&mut tx, workspace, &path, pack.id)
        .await?
        .ok_or_else(invalid)?;
    let current = offered.chosen.map(|chosen| chosen.level);
    let entry = levelled(path.origin, &path.framework).ok_or_else(invalid)?;
    let (wanted, accepted) = match input.level {
        None if input.with_privacy => return Err(invalid()),
        None => (None, Vec::new()),
        Some(id) => {
            let level = entry
                .levels
                .iter()
                .find(|level| level.id == id)
                .filter(|_| offered.options.iter().any(|option| option.level == id))
                .ok_or_else(invalid)?;
            if input.with_privacy && !entry.offers_privacy {
                return Err(invalid());
            }
            let mut accepted = level.accepts.to_vec();
            if input.with_privacy {
                accepted.push(PRIVACY);
            }
            let wanted = FrameworkLevel {
                level: id,
                with_privacy: input.with_privacy,
            };
            (Some(wanted), accepted)
        }
    };
    if wanted != current {
        sqlx::query(
            "INSERT INTO framework_level_choices
                 (workspace_id, pack_id, level, with_privacy, accepted, chosen_by_member_id)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(workspace)
        .bind(pack.id)
        .bind(wanted.as_ref().map(|wanted| wanted.level.as_str()))
        .bind(input.with_privacy)
        .bind(accepted)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(database_input)?;
        let name: String = sqlx::query_scalar(
            "SELECT name FROM framework_packs WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace)
        .bind(pack.id)
        .fetch_one(&mut *tx)
        .await
        .map_err(database_unavailable)?;
        let in_force = chosen(&mut tx, workspace, &[pack.id], None)
            .await?
            .remove(&pack.id);
        let display_name = match in_force {
            Some(chosen) => format!("{name}: {}", chosen.name),
            None => name,
        };
        program_activity::program_record(
            &mut tx,
            &member,
            "framework_level_chosen",
            ProgramRecord::Framework {
                id: pack.id.to_string(),
                display_name: &display_name,
            },
        )
        .await?;
    }
    let levels = of_pack(&mut tx, workspace, &path, pack.id)
        .await?
        .ok_or_else(invalid)?;
    tx.commit().await.map_err(database_unavailable)?;
    Ok(Json(FrameworkLevelResponse {
        access: member,
        levels,
    }))
}
