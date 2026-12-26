//! Reads behind the connector coverage view: the active frameworks, how many of their
//! requirements the coverage reaches, and the workspace's controls for each test.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{FromRow, PgConnection};

use super::{
    ActivePack, Assembled, ConnectorState, Coverage, Framework, Progress, RuleControls, ScopeKind,
    UnreadScope, assemble, connector_states, providers,
    scopes::{Configured, Scopes, kind_of},
};
use crate::{
    access::Member,
    checks::{CheckStatus, left_by_aws_account},
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState},
    control_register::starter_controls::library::Library,
    framework_packs::{Origin, REQUIREMENT_IS_SECTION, applicability::REQUIREMENT_APPLIES},
    github_inventory::{current_organization_record, organization_rule_ids},
    test_catalog::{CatalogRule, DirectMappings},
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
         WHERE p.workspace_id = $1 AND NOT p.superseded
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
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) AS requirement_count,
                count(*) FILTER (WHERE r.identifier = ANY($3)) AS with_test,
                count(*) FILTER (WHERE r.identifier = ANY($4)) AS covered
         FROM framework_pack_requirements r
         WHERE r.workspace_id = $1 AND r.pack_id = $2 AND NOT {REQUIREMENT_IS_SECTION}
           AND {REQUIREMENT_APPLIES}"
    )))
    .bind(workspace)
    .bind(pack)
    .bind(with_test)
    .bind(covered)
    .fetch_one(connection)
    .await
}

fn unread_from_scope(
    provider: Provider,
    kind: ScopeKind,
    configured: &Configured,
    scope: &ScopeState,
) -> UnreadScope {
    let reasons: Vec<CoverageReason> = scope
        .coverage_reasons
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    UnreadScope {
        target_id: scope.target_id.clone(),
        target_name: configured
            .name_of(provider, kind, &scope.target_id)
            .unwrap_or(&scope.target_id)
            .to_owned(),
        kind,
        has_run: true,
        reasons,
        unset_settings: scope.unset_settings.clone(),
        overlapping_settings: scope.overlapping_settings.clone(),
        run_reason: scope.run_reason.clone(),
    }
}

/// Whether a scope's latest result counts as automated coverage: its run read the whole scope and
/// reached a decided outcome (`Passed`, `Failed`, or `NotApplicable`). Scheduled
/// `github.change-approval` runs are exempt because a complete window with zero merged pull
/// requests (`no_changes`) records `InsufficientEvidence` while covering the whole window.
fn scope_covers(rule: &CatalogRule, scope: &ScopeState) -> bool {
    scope.coverage == CoverageState::Complete
        && (rule.scheduled() || scope.result != CheckStatus::InsufficientEvidence)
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
) -> Result<Vec<Progress>, sqlx::Error> {
    let results = view::results(connection, viewer, sources, rules).await?;
    Ok(results
        .rules
        .iter()
        .map(|entry| {
            let provider = entry.rule.provider();
            let health = sources.health(provider);
            let wanted = configured.of(provider, entry.rule.rule.id);
            let decided = configured.is_decided(provider, entry.rule.rule.id);
            let kind = kind_of(provider, entry.rule.rule.id);
            let scopes: Vec<&ScopeState> = entry
                .scopes
                .iter()
                .filter(|scope| wanted.holds(&scope.target_id) && !scope.never_read())
                .collect();
            let partial: Vec<&ScopeState> = scopes
                .iter()
                .copied()
                .filter(|scope| scope.coverage != CoverageState::Complete)
                .collect();
            let mut partial_reason_set: BTreeSet<CoverageReason> = partial
                .iter()
                .flat_map(|scope| scope.coverage_reasons.iter().copied())
                .collect();
            if let Some(reason) = wanted.run_failure_reason() {
                partial_reason_set.insert(reason);
            }
            let partial_reasons: Vec<CoverageReason> = partial_reason_set.into_iter().collect();
            let partial_run_reason = partial.iter().find_map(|scope| scope.run_reason.clone());
            let read_whole_scope = decided
                && match wanted {
                    Scopes::Recorded => {
                        !scopes.is_empty()
                            && scopes.iter().all(|scope| scope_covers(entry.rule, scope))
                    }
                    Scopes::Only(targets) => {
                        !targets.is_empty()
                            && targets.iter().all(|target| {
                                scopes.iter().any(|scope| {
                                    scope.target_id == *target && scope_covers(entry.rule, scope)
                                })
                            })
                    }
                    Scopes::Unlisted | Scopes::UnlistedOrg { .. } => false,
                };
            let unread_scopes = if health == HealthState::NotConfigured
                || read_whole_scope
                || (scopes.is_empty() && wanted.run_failure_reason().is_none())
            {
                Vec::new()
            } else {
                let mut unread: Vec<UnreadScope> = match wanted {
                    Scopes::Only(targets) => targets
                        .iter()
                        .filter_map(|target| {
                            match scopes.iter().find(|scope| scope.target_id == *target) {
                                Some(scope) if scope.coverage == CoverageState::Complete => None,
                                Some(scope) => {
                                    Some(unread_from_scope(provider, kind, configured, scope))
                                }
                                None => Some(UnreadScope {
                                    target_id: target.clone(),
                                    target_name: configured
                                        .name_of(provider, kind, target)
                                        .unwrap_or(target)
                                        .to_owned(),
                                    kind,
                                    has_run: false,
                                    reasons: Vec::new(),
                                    unset_settings: Vec::new(),
                                    overlapping_settings: Vec::new(),
                                    run_reason: None,
                                }),
                            }
                        })
                        .collect(),
                    Scopes::Recorded | Scopes::Unlisted => partial
                        .iter()
                        .map(|scope| unread_from_scope(provider, kind, configured, scope))
                        .collect(),
                    Scopes::UnlistedOrg {
                        org, run_failure, ..
                    } => {
                        let mut items: Vec<UnreadScope> = partial
                            .iter()
                            .map(|scope| {
                                let scope_kind = if scope.target_id == org {
                                    ScopeKind::Organization
                                } else {
                                    kind
                                };
                                unread_from_scope(provider, scope_kind, configured, scope)
                            })
                            .collect();
                        if let Some(Some(reason)) = run_failure
                            && !items.iter().any(|item| item.target_id == org)
                        {
                            items.push(UnreadScope {
                                target_id: org.to_owned(),
                                target_name: configured
                                    .name_of(provider, ScopeKind::Organization, org)
                                    .unwrap_or(org)
                                    .to_owned(),
                                kind: ScopeKind::Organization,
                                has_run: true,
                                reasons: vec![reason],
                                unset_settings: Vec::new(),
                                overlapping_settings: Vec::new(),
                                run_reason: None,
                            });
                        }
                        items
                    }
                };
                unread.sort_by(|a, b| {
                    (&a.target_name, &a.target_id).cmp(&(&b.target_name, &b.target_id))
                });
                unread
            };
            Progress {
                rule_id: entry.rule.rule.id,
                provider,
                health,
                last_complete_run_at: scopes
                    .iter()
                    .filter_map(|scope| scope.last_complete_run_at)
                    .max(),
                read_whole_scope,
                partial_reasons,
                partial_run_reason,
                unread_scopes,
            }
        })
        .collect())
}

#[derive(FromRow)]
struct TargetNameRow {
    provider: String,
    target_id: String,
    target_name: String,
}

/// Fills display names for unread scopes whose name did not come from a connector configuration
/// table by reading the latest recorded `target_name` for `(provider, target_id)` in this
/// workspace, then keeps each test's unread scopes sorted by display name.
async fn resolve_unread_scope_names(
    connection: &mut PgConnection,
    workspace: &str,
    configured: &Configured,
    items: &mut [Progress],
) -> Result<(), sqlx::Error> {
    let mut missing: BTreeSet<(&'static str, String)> = BTreeSet::new();
    for item in items.iter() {
        for scope in &item.unread_scopes {
            if configured
                .name_of(item.provider, scope.kind, &scope.target_id)
                .is_none()
            {
                missing.insert((item.provider.as_str(), scope.target_id.clone()));
            }
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    let providers: Vec<&str> = missing.iter().map(|(provider, _)| *provider).collect();
    let target_ids: Vec<&str> = missing
        .iter()
        .map(|(_, target_id)| target_id.as_str())
        .collect();
    let rows: Vec<TargetNameRow> = sqlx::query_as(
        // `live_connector_heads` holds the newest result of every test on every target, except those of
        // retired custom tests and removed accounts, so the older ones are not read. The `split_part`
        // condition follows from the one after it and lets the targets be hashed.
        "SELECT newest.provider, newest.target_id, record.target_name
         FROM (
             SELECT DISTINCT ON (head.provider, wanted.target_id)
                    head.provider, wanted.target_id, head.check_id
             FROM live_connector_heads head
             JOIN UNNEST($2::text[], $3::text[]) AS wanted(provider, target_id)
               ON head.provider = wanted.provider
              AND split_part(head.target_id, '#', 1) = split_part(wanted.target_id, '#', 1)
              AND (head.target_id = wanted.target_id
                   OR (head.rule_id = 'github.change-approval'
                       AND split_part(head.target_id, '#', 1) = wanted.target_id))
             WHERE head.workspace_id = $1 AND head.target_id NOT LIKE 'prowler:%'
             ORDER BY head.provider, wanted.target_id, head.checked_at DESC, head.check_id DESC
         ) newest
         JOIN connector_check_records record
           ON (record.workspace_id, record.check_id) = ($1, newest.check_id)",
    )
    .bind(workspace)
    .bind(&providers)
    .bind(&target_ids)
    .fetch_all(connection)
    .await?;
    let recorded: BTreeMap<(String, String), String> = rows
        .into_iter()
        .map(|row| ((row.provider, row.target_id), row.target_name))
        .collect();
    if recorded.is_empty() {
        return Ok(());
    }
    for item in items.iter_mut() {
        let mut updated = false;
        for scope in &mut item.unread_scopes {
            if configured
                .name_of(item.provider, scope.kind, &scope.target_id)
                .is_none()
                && let Some(name) =
                    recorded.get(&(item.provider.as_str().to_owned(), scope.target_id.clone()))
            {
                scope.target_name = name.clone();
                updated = true;
            }
        }
        if updated {
            item.unread_scopes.sort_by(|a, b| {
                (&a.target_name, &a.target_id).cmp(&(&b.target_name, &b.target_id))
            });
        }
    }
    Ok(())
}

/// The controls of every rule, in two reads for the whole catalog.
async fn controls(
    connection: &mut PgConnection,
    viewer: Viewer<'_>,
    rules: &'static [CatalogRule],
    library: &'static Library,
) -> Result<BTreeMap<&'static str, RuleControls>, sqlx::Error> {
    let mut by_rule: BTreeMap<&'static str, RuleControls> =
        view::starter_controls_of_rules(&mut *connection, viewer, rules, library)
            .await?
            .into_iter()
            .map(|(rule, starter)| {
                (
                    rule,
                    RuleControls {
                        intended: Vec::new(),
                        starter,
                    },
                )
            })
            .collect();
    let intended = view::intended_controls_of_rules(connection, viewer, rules, library).await?;
    for (rule, control) in intended {
        by_rule.entry(rule).or_default().intended.push(control);
    }
    Ok(by_rule)
}

/// Targets read per test to show that its connector completed a run.
const COMPLETED_TARGETS_PER_RULE: i64 = 20;

#[derive(FromRow)]
struct CompletedRow {
    rule_id: String,
    target_id: String,
}

/// The connectors of `rules` whose newest results alone show that they completed a run: a result in
/// force that read its whole scope, in a scope the connector reads now. A connector this leaves out
/// may still have completed one, in a target that came back or in an older run.
async fn seen_complete(
    connection: &mut PgConnection,
    workspace: &str,
    sources: &Sources,
    configured: &Configured,
    rules: &[&CatalogRule],
) -> Result<BTreeSet<Provider>, sqlx::Error> {
    // The scheduled GitHub test is read by its runs, not by its results.
    let rule_ids: Vec<&str> = rules
        .iter()
        .filter(|rule| !rule.scheduled())
        .map(|rule| rule.rule.id)
        .collect();
    let rows: Vec<CompletedRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT read.rule_id, read.target_id
         FROM unnest($2::text[]) AS asked(rule_id)
         CROSS JOIN LATERAL (
             SELECT record.rule_id, record.target_id
             FROM live_connector_heads head
             JOIN connector_check_records record
               ON (record.workspace_id, record.check_id) = (head.workspace_id, head.check_id)
             WHERE (head.workspace_id, head.rule_id) = ($1, asked.rule_id)
               AND record.coverage = 'complete' AND record.target_id NOT LIKE 'prowler:%'
               AND NOT EXISTS (SELECT 1 FROM custom_rule_results custom
                               WHERE (custom.workspace_id, custom.check_id)
                                   = (record.workspace_id, record.check_id))
               AND NOT EXISTS (SELECT 1 FROM connector_repositories_left known
                               WHERE (known.workspace_id, known.provider, known.repository_id)
                                   = ($1, record.provider, split_part(record.target_id, '#', 1)))
               AND NOT {left}
               AND {current}
             LIMIT $5
         ) read",
        left = left_by_aws_account(
            "record.workspace_id",
            "record.provider",
            "record.target_id",
            "head.checked_at",
        ),
        current = current_organization_record("record", "$3", "$4"),
    )))
    .bind(workspace)
    .bind(&rule_ids)
    .bind(organization_rule_ids())
    .bind(
        sources
            .github_installation
            .map(|installation| installation.to_string()),
    )
    .bind(COMPLETED_TARGETS_PER_RULE)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .iter()
        .filter_map(|row| {
            let rule = rules.iter().find(|rule| rule.rule.id == row.rule_id)?;
            configured
                .of(rule.provider(), rule.rule.id)
                .holds(&row.target_id)
                .then(|| rule.provider())
        })
        .collect())
}

/// Whether any run of `rules`, however old and in whatever target, read its whole scope.
async fn ever_complete(
    connection: &mut PgConnection,
    workspace: &str,
    rules: &[&CatalogRule],
) -> Result<bool, sqlx::Error> {
    let rule_ids: Vec<&str> = rules.iter().map(|rule| rule.rule.id).collect();
    sqlx::query_scalar(
        "SELECT EXISTS (
                SELECT 1 FROM unnest($2::text[]) AS asked(rule_id)
                CROSS JOIN LATERAL (
                    SELECT 1 FROM connector_check_records record
                    WHERE (record.workspace_id, record.rule_id) = ($1, asked.rule_id)
                      AND record.coverage = 'complete'
                    LIMIT 1
                ) read)
            OR ($3 AND EXISTS (SELECT 1 FROM github_scheduled_check_runs run
                               WHERE run.workspace_id = $1 AND run.complete))",
    )
    .bind(workspace)
    .bind(&rule_ids)
    .bind(rules.iter().any(|rule| rule.scheduled()))
    .fetch_one(connection)
    .await
}

/// Where each connector stands for one workspace, read without the framework counts and controls
/// the coverage view adds. The latest result of every test is read only when a connector that is set
/// up and works completed a run once, and its newest results do not show whether that run still
/// speaks for what it reads now ([`seen_complete`]).
pub(crate) async fn states(
    connection: &mut PgConnection,
    workspace: &str,
    sources: &Sources,
    configured: &Configured,
    rules: &[CatalogRule],
) -> Result<Vec<(Provider, ConnectorState)>, sqlx::Error> {
    // Only for these does the state depend on a completed run.
    let asked: Vec<&CatalogRule> = rules
        .iter()
        .filter(|rule| {
            ConnectorState::of(sources.health(rule.provider()), false) == ConnectorState::NeverRun
        })
        .collect();
    let complete = seen_complete(connection, workspace, sources, configured, &asked).await?;
    let unseen: Vec<&CatalogRule> = asked
        .into_iter()
        .filter(|rule| !complete.contains(&rule.provider()))
        .collect();
    if !ever_complete(connection, workspace, &unseen).await? {
        return Ok(providers(rules)
            .into_iter()
            .map(|provider| {
                let state =
                    ConnectorState::of(sources.health(provider), complete.contains(&provider));
                (provider, state)
            })
            .collect());
    }
    let viewer = Viewer {
        workspace,
        reviewer: None,
    };
    let progress = progress(connection, viewer, sources, configured, rules).await?;
    Ok(connector_states(rules, &progress))
}

/// The connector coverage of one workspace: operators only, so every control is visible.
pub(crate) async fn read(
    connection: &mut PgConnection,
    member: Member,
    sources: &Sources,
    configured: &Configured,
    rules: &'static [CatalogRule],
    library: &'static Library,
    direct: &DirectMappings,
) -> Result<Coverage, sqlx::Error> {
    let viewer = Viewer {
        workspace: &member.workspace_id,
        reviewer: None,
    };
    let packs = active_packs(connection, viewer.workspace).await?;
    let mut progress = progress(connection, viewer, sources, configured, rules).await?;
    resolve_unread_scope_names(connection, viewer.workspace, configured, &mut progress).await?;
    let controls = controls(connection, viewer, rules, library).await?;
    let Assembled { connectors, codes } = assemble(rules, direct, &packs, &progress, controls);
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
