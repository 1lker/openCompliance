//! Reads behind the connector coverage view: the active frameworks, how many of their
//! requirements the coverage reaches, and the workspace's controls for each test.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{FromRow, PgConnection};

use super::{
    ActivePack, Assembled, Coverage, Framework, Progress, RuleControls, assemble,
    scopes::{Configured, Scopes},
};
use crate::{
    access::Member,
    connector_contract::{CoverageReason, CoverageState},
    control_register::starter_controls::library::Library,
    framework_packs::{Origin, REQUIREMENT_IS_SECTION},
    test_catalog::CatalogRule,
    test_catalog_view::{self as view, ScopeState, Sources, Viewer},
};

#[derive(FromRow)]
struct PackRow {
    id: i64,
    origin: Origin,
    framework: String,
    edition: String,
    name: String,
}

/// The workspace's active packs, oldest recording first. A deactivated pack keeps its recorded
/// requirements and control mappings but is not listed.
async fn active_packs(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<ActivePack>, sqlx::Error> {
    let rows: Vec<PackRow> = sqlx::query_as(
        "SELECT p.id, p.origin, p.framework, p.edition, p.name
         FROM framework_packs p
         JOIN LATERAL (
             SELECT a.active FROM framework_pack_activations a
             WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
             ORDER BY a.id DESC LIMIT 1
         ) latest ON latest.active
         WHERE p.workspace_id = $1
         ORDER BY p.recorded_at, p.id",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(|row| ActivePack {
            id: row.id,
            origin: row.origin,
            framework: row.framework,
            edition: row.edition,
            name: row.name,
        })
        .collect())
}

#[derive(FromRow)]
struct Counts {
    requirement_count: i64,
    with_test: i64,
    covered: i64,
}

/// How many of the pack's requirements that controls can map to (not the sections that group
/// them) are named by `with_test` and by `covered`.
async fn count(
    connection: &mut PgConnection,
    workspace: &str,
    pack: i64,
    with_test: &[String],
    covered: &[String],
) -> Result<Counts, sqlx::Error> {
    sqlx::query_as(&format!(
        "SELECT count(*) AS requirement_count,
                count(*) FILTER (WHERE r.identifier = ANY($3)) AS with_test,
                count(*) FILTER (WHERE r.identifier = ANY($4)) AS covered
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND NOT {REQUIREMENT_IS_SECTION}"
    ))
    .bind(workspace)
    .bind(pack)
    .bind(with_test)
    .bind(covered)
    .fetch_one(connection)
    .await
}

/// What the test catalog holds for every rule: the connector's health, the newest run that read
/// its whole scope, and whether the latest result of every scope the connector is configured to
/// read for the rule did. A configured scope with no result has not been read, and a scope taken
/// out of the configuration is left out.
async fn progress(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    sources: &Sources,
    configured: &Configured,
    rules: &[CatalogRule],
    library: &'static Library,
) -> Result<Vec<Progress>, sqlx::Error> {
    let catalog = view::catalog(connection, viewer, sources, rules, library).await?;
    Ok(catalog
        .entries
        .iter()
        .map(|entry| {
            let wanted = configured.of(entry.provider, entry.rule_id);
            let scopes: Vec<&ScopeState> = entry
                .scopes
                .iter()
                .filter(|scope| wanted.holds(&scope.target_id))
                .collect();
            let partial: Vec<&ScopeState> = scopes
                .iter()
                .copied()
                .filter(|scope| scope.coverage != CoverageState::Complete)
                .collect();
            let partial_reasons: Vec<CoverageReason> = partial
                .iter()
                .flat_map(|scope| scope.coverage_reasons.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let partial_run_reason = partial.iter().find_map(|scope| scope.run_reason.clone());
            let read_whole_scope = match wanted {
                Scopes::Recorded => !scopes.is_empty() && partial.is_empty(),
                Scopes::Only(targets) => {
                    !targets.is_empty()
                        && targets.iter().all(|target| {
                            scopes.iter().any(|scope| {
                                scope.target_id == *target
                                    && scope.coverage == CoverageState::Complete
                            })
                        })
                }
                Scopes::Unlisted => false,
            };
            Progress {
                rule_id: entry.rule_id,
                provider: entry.provider,
                health: entry.connector_health,
                last_complete_run_at: scopes
                    .iter()
                    .filter_map(|scope| scope.last_complete_run_at)
                    .max(),
                read_whole_scope,
                partial_reasons,
                partial_run_reason,
            }
        })
        .collect())
}

async fn controls(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rules: &'static [CatalogRule],
    library: &'static Library,
) -> Result<BTreeMap<&'static str, RuleControls>, sqlx::Error> {
    let mut by_rule = BTreeMap::new();
    for rule in rules {
        let intended = view::intended_controls(connection, viewer, rule).await?;
        let (starter, _) =
            view::starter_and_detached_controls(connection, viewer, rule, library).await?;
        by_rule.insert(rule.rule.id, RuleControls { intended, starter });
    }
    Ok(by_rule)
}

/// The connector coverage of one workspace: operators only, so every control is visible.
pub(crate) async fn read(
    connection: &mut PgConnection,
    member: Member,
    sources: &Sources,
    configured: &Configured,
    rules: &'static [CatalogRule],
    library: &'static Library,
) -> Result<Coverage, sqlx::Error> {
    let viewer = Viewer {
        workspace: &member.workspace_id,
        reviewer: None,
    };
    let packs = active_packs(connection, viewer.workspace).await?;
    let progress = progress(connection, viewer, sources, configured, rules, library).await?;
    let controls = controls(connection, viewer, rules, library).await?;
    let Assembled { connectors, codes } = assemble(rules, library, &packs, &progress, controls);
    let mut frameworks = Vec::with_capacity(packs.len());
    for (pack, codes) in packs.into_iter().zip(codes) {
        let counts = count(
            connection,
            viewer.workspace,
            pack.id,
            &codes.with_test,
            &codes.covered,
        )
        .await?;
        frameworks.push(Framework {
            origin: pack.origin,
            framework: pack.framework,
            edition: pack.edition,
            name: pack.name,
            requirement_count: counts.requirement_count,
            with_test: counts.with_test,
            manual_only: counts.requirement_count - counts.with_test,
            covered: counts.covered,
        });
    }
    Ok(Coverage {
        access: member,
        frameworks,
        connectors,
    })
}
