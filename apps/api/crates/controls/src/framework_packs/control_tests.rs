//! The tests of the controls mapped to one requirement. They are listed apart from the
//! requirement's automated tests and never count as one: a test supports a requirement only
//! through its direct mapping (`test_catalog::direct`).

use axum::{
    Json,
    extract::{Path, State, rejection::PathRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use utoipa::ToSchema;

use super::{Origin, PackPath, active_pack};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member},
    connector_contract::Provider,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION,
        starter_controls::library::{self, Library},
    },
    errors::{database_unavailable, not_found},
    test_catalog::{CatalogRule, DirectMappings, SHIPPED, direct, rule_of},
};

/// Identifies one requirement of one pack version from the route.
#[derive(Deserialize)]
pub struct RequirementPath {
    origin: Origin,
    framework: String,
    edition: String,
    identifier: String,
}

impl RequirementPath {
    /// The origin, framework, edition and requirement identifier.
    pub(crate) fn parts(&self) -> (Origin, &str, &str, &str) {
        (
            self.origin,
            &self.framework,
            &self.edition,
            &self.identifier,
        )
    }
}

/// A mapped control that a test checks.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RequirementControlTestControl)]
pub(crate) struct TestControl {
    control_id: String,
    /// The control's current revision, whose title is given.
    control_revision: i32,
    title: String,
}

/// A shipped test of a control mapped to the requirement. It does not count as an automated
/// test of the requirement.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
#[schema(as = RequirementControlTest)]
pub(crate) struct ControlTest {
    rule_id: &'static str,
    title: &'static str,
    provider: Provider,
    /// The mapped controls whose current revision names the test, or that were adopted from a
    /// starter entry naming it among its connector tests, in mapping order.
    controls: Vec<TestControl>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RequirementControlTests {
    access: Member,
    /// In catalog order. A test that maps to the requirement directly is not listed here.
    tests: Vec<ControlTest>,
}

#[derive(FromRow)]
struct MappedControl {
    control_id: String,
    control_revision: i32,
    title: String,
    rule_version: Option<String>,
    library_entries: Vec<String>,
}

impl MappedControl {
    /// The catalog rules that check the control: the automated rule its current revision names
    /// and the connector tests of the starter entries it was adopted from. An entry's automated
    /// rule was copied into the control at adoption, so only the current revision decides it: a
    /// later revision that drops or replaces it takes effect here.
    fn rules(&self, library: &Library) -> Vec<&'static CatalogRule> {
        let named = self.rule_version.iter().map(String::as_str).chain(
            self.library_entries
                .iter()
                .filter_map(|id| library.entry(id))
                .flat_map(|entry| entry.connector_tests.iter().map(String::as_str)),
        );
        named.filter_map(rule_of).collect()
    }
}

/// The tests of `controls`, each with the controls it checks, in catalog order, leaving out the
/// tests `counts` says already count for the requirement.
fn tests_of(
    controls: &[MappedControl],
    library: &Library,
    rules: &'static [CatalogRule],
    counts: impl Fn(&str) -> bool,
) -> Vec<ControlTest> {
    let checked: Vec<Vec<&'static CatalogRule>> = controls
        .iter()
        .map(|control| control.rules(library))
        .collect();
    rules
        .iter()
        .filter(|rule| !counts(rule.rule.id))
        .filter_map(|rule| {
            let controls: Vec<TestControl> = controls
                .iter()
                .zip(&checked)
                .filter(|(_, rules)| rules.iter().any(|named| named.rule.id == rule.rule.id))
                .map(|(control, _)| TestControl {
                    control_id: control.control_id.clone(),
                    control_revision: control.control_revision,
                    title: control.title.clone(),
                })
                .collect();
            (!controls.is_empty()).then(|| ControlTest {
                rule_id: rule.rule.id,
                title: rule.rule.title,
                provider: rule.provider(),
                controls,
            })
        })
        .collect()
}

/// Whether a test of a shipped pack's requirement counts as its automated test.
fn counts(direct: &DirectMappings, path: &RequirementPath, rule_id: &str) -> bool {
    path.origin == Origin::Shipped
        && direct.supports(rule_id, &path.framework, &path.edition, &path.identifier)
}

#[utoipa::path(
    get, path = "/api/framework-packs/{origin}/{framework}/{edition}/requirements/{identifier}/control-tests",
    operation_id = "listRequirementControlTests",
    params(
        ("origin" = Origin, Path, description = "shipped or custom"),
        ("framework" = String, Path, description = "Pack framework identifier"),
        ("edition" = String, Path, description = "Pack edition"),
        ("identifier" = String, Path, description = "Requirement identifier")
    ),
    responses(
        (status = 200, description = "The tests of the controls mapped to the requirement that do not map to it directly, so do not count as its automated tests", body = RequirementControlTests),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Pack or requirement unavailable in this scope", body = ApiError),
        (status = 409, description = "The pack is not active in this workspace", body = ApiError),
        (status = 500, description = "The tests could not be read", body = ApiError)
    )
)]
pub async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    path: Result<Path<RequirementPath>, PathRejection>,
) -> Result<Json<RequirementControlTests>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path(path) = path.map_err(|_| not_found())?;
    // PostgreSQL text holds no NUL byte: such a path names nothing that exists.
    if [&path.framework, &path.edition, &path.identifier]
        .iter()
        .any(|part| part.contains('\0'))
    {
        return Err(not_found());
    }
    let library = library::shipped()?;
    let direct = direct::shipped()?;
    let pack = active_pack(
        &mut tx,
        &member,
        &PackPath {
            origin: path.origin,
            framework: path.framework.clone(),
            edition: path.edition.clone(),
        },
        false,
    )
    .await?;
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM framework_pack_requirements req
                        WHERE req.workspace_id = $1 AND req.pack_id = $2 AND req.identifier = $3)",
    )
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(&path.identifier)
    .fetch_one(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    if !known {
        return Err(not_found());
    }
    let controls: Vec<MappedControl> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id::text AS control_id, COALESCE(latest.revision, 1) AS control_revision,
                snapshot.definition->>'title' AS title,
                snapshot.definition->>'automatedRule' AS rule_version,
                ARRAY(SELECT adopted.library_entry_id FROM control_adoption_entries adopted
                      WHERE (adopted.workspace_id, adopted.control_id) = (c.workspace_id, c.id)
                        AND adopted.library_entry_id IS NOT NULL
                      ORDER BY adopted.id) AS library_entries
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements req
           ON (req.workspace_id, req.id) = (m.workspace_id, m.requirement_id)
         JOIN program_controls c ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
         ) snapshot
         WHERE m.workspace_id = $1 AND req.pack_id = $2 AND req.identifier = $3
           AND m.unmapped_at IS NULL
           AND c.retired_at IS NULL
         ORDER BY m.id"
    )))
    .bind(&member.workspace_id)
    .bind(pack.id)
    .bind(&path.identifier)
    .fetch_all(&mut *tx)
    .await
    .map_err(database_unavailable)?;
    tx.commit().await.map_err(database_unavailable)?;
    let tests = tests_of(&controls, library, SHIPPED, |rule_id| {
        counts(direct, &path, rule_id)
    });
    Ok(Json(RequirementControlTests {
        access: member,
        tests,
    }))
}
