//! Database storage, expected-scope evaluation, live control mapping, and IAN-101 exception
//! joins for full Prowler AWS scan imports.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json};

use super::{
    catalog::{self, FrameworkTagKind, ProwlerCheckScope},
    check_identity,
    offline::{FindingVerificationReceipt, FindingVerificationTarget, VERIFICATION_FORMAT_V1},
    parser::{self, ParsedFinding, ParsedReport, ReportedVerdict},
    types::{
        AccountSource, AssessmentState, ControlProwlerFindingsQuery,
        DecideProwlerFrameworkSuggestionRequest, EffectiveVerdict, ListFindingsQuery,
        ListSuggestionsQuery, ProwlerCatalogMatchedControl, ProwlerControlFindingsSummary,
        ProwlerFindingView, ProwlerFrameworkSuggestionCounts, ProwlerFrameworkSuggestionView,
        ProwlerImportErrorBody, ProwlerImportSettings, ProwlerScanImportSummary,
        ProwlerScopeAssessmentView, ScopeItemKind, ScopeVerdict, SuggestionDecisionAction,
        SuggestionStatus, UpdateProwlerImportSettingsRequest,
    },
    versions,
};
use crate::{
    AppError, ErrorCode,
    access::{self, Member},
    aws_connector,
    connector_contract::imported,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, PAGE_SIZE,
        retirement::require_not_retired,
        revisions::{current_revision, require_control},
        starter_controls::library,
    },
    errors::{self, conflict, forbidden, invalid, not_found, unprocessable},
    framework_packs::{Origin, REQUIREMENT_IS_SECTION},
    test_catalog, valid_id,
    validation::positive_id,
};

/// SQL predicate: whether finding alias `f` is currently covered by an active, approved,
/// unexpired IAN-101 exception (either directly on `f.check_id` or via `check_exception_coverage`).
pub const ACTIVE_EXCEPTION_SQL: &str = "(
    f.reported_verdict = 'fail'
    AND (
        EXISTS (
            SELECT 1
            FROM check_exception_proposals p
            JOIN check_exception_decisions d
              ON (d.workspace_id, d.check_id, d.exception_id)
               = (p.workspace_id, p.check_id, p.id)
            WHERE (p.workspace_id, p.check_id) = (f.workspace_id, f.check_id)
              AND d.decision = 'approved'
              AND p.expires_at > statement_timestamp()
        )
        OR EXISTS (
            SELECT 1
            FROM check_exception_coverage cov
            JOIN check_exception_proposals p
              ON (p.workspace_id, p.check_id, p.id)
               = (cov.workspace_id, cov.check_id, cov.exception_id)
            JOIN check_exception_decisions d
              ON (d.workspace_id, d.check_id, d.exception_id)
               = (p.workspace_id, p.check_id, p.id)
            WHERE (cov.workspace_id, cov.covered_check_id) = (f.workspace_id, f.check_id)
              AND d.decision = 'approved'
              AND p.expires_at > statement_timestamp()
        )
    )
)";

const SCAN_SUMMARY_SELECT: &str = "
    WITH ranked AS (
        SELECT s.*,
               FIRST_VALUE(s.id) OVER (
                   PARTITION BY s.workspace_id
                   ORDER BY s.observed_at DESC, s.id DESC
               ) AS latest_scan_id
        FROM prowler_scan_imports s
        WHERE s.workspace_id = $1
    )
    SELECT id::text AS id,
           'sha256:' || source_sha256 AS source_digest,
           source_size_bytes,
           file_name,
           scanner_version,
           ocsf_schema_version,
           account_id,
           account_source,
           observed_from,
           observed_at,
           finding_count,
           passed_count,
           failed_count,
           muted_count,
           insufficient_evidence_count,
           expected_checks,
           expected_regions,
           expected_services,
           imported_by_member_id,
           imported_at,
           (id = latest_scan_id) AS is_latest_by_observation_time,
           CASE WHEN id = latest_scan_id THEN NULL ELSE latest_scan_id::text END
               AS superseded_by_scan_id
    FROM ranked";

/// Resolved expected AWS account for one workspace.
#[derive(Clone, Debug)]
pub struct ResolvedAccount {
    pub expected_account_id: Option<String>,
    pub account_source: AccountSource,
    pub configured_aws_connector_account_id: Option<String>,
    pub declared_account_id: Option<String>,
}

/// Resolves the workspace's expected AWS account. Once a workspace has imported scans, their
/// `account_id` is authoritative over both `aws_connector::Config` and any stale declared
/// setting; before any scan exists, a configured AWS connector takes precedence over declared
/// settings regardless of whether the connector is currently disconnected.
pub fn resolve_account(
    workspace_id: &str,
    aws_config: Option<&aws_connector::Config>,
    declared_account_id: Option<String>,
    locked_scan_account_id: Option<String>,
) -> ResolvedAccount {
    let configured_aws_connector_account_id = aws_config
        .filter(|config| config.workspace() == workspace_id)
        .map(|config| config.account_id().to_owned());
    if let Some(scan_account) = locked_scan_account_id {
        let account_source =
            if configured_aws_connector_account_id.as_deref() == Some(scan_account.as_str()) {
                AccountSource::AwsConnector
            } else {
                AccountSource::ProwlerSettings
            };
        ResolvedAccount {
            expected_account_id: Some(scan_account),
            account_source,
            configured_aws_connector_account_id,
            declared_account_id,
        }
    } else if let Some(account_id) = configured_aws_connector_account_id.clone() {
        ResolvedAccount {
            expected_account_id: Some(account_id),
            account_source: AccountSource::AwsConnector,
            configured_aws_connector_account_id,
            declared_account_id,
        }
    } else if let Some(account_id) = declared_account_id.clone() {
        ResolvedAccount {
            expected_account_id: Some(account_id),
            account_source: AccountSource::ProwlerSettings,
            configured_aws_connector_account_id: None,
            declared_account_id,
        }
    } else {
        ResolvedAccount {
            expected_account_id: None,
            account_source: AccountSource::Unconfigured,
            configured_aws_connector_account_id: None,
            declared_account_id: None,
        }
    }
}

async fn locked_scan_account(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Option<String>, AppError> {
    sqlx::query_scalar::<_, String>(
        "SELECT account_id FROM prowler_scan_imports
         WHERE workspace_id = $1
         ORDER BY id ASC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Serializes concurrent Prowler scan imports and settings updates within one workspace.
pub async fn lock_workspace_import(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(), AppError> {
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('prowler-workspace-import:' || $1, 0))",
    )
    .bind(workspace_id)
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct SettingsRow {
    aws_account_id: Option<String>,
    expected_checks: Vec<String>,
    expected_regions: Vec<String>,
    expected_services: Vec<String>,
    updated_by_member_id: String,
    updated_at: DateTime<Utc>,
}

pub async fn read_settings(
    connection: &mut PgConnection,
    workspace_id: &str,
    aws_config: Option<&aws_connector::Config>,
) -> Result<ProwlerImportSettings, AppError> {
    let row = sqlx::query_as::<_, SettingsRow>(
        "SELECT aws_account_id, expected_checks, expected_regions, expected_services,
                updated_by_member_id, updated_at
         FROM prowler_import_settings
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    let locked_scan = locked_scan_account(connection, workspace_id).await?;
    let account_locked = locked_scan.is_some();

    let (declared, expected_checks, expected_regions, expected_services, updated_by, updated_at) =
        match row {
            Some(row) => (
                row.aws_account_id,
                row.expected_checks,
                row.expected_regions,
                row.expected_services,
                Some(row.updated_by_member_id),
                Some(row.updated_at),
            ),
            None => (None, Vec::new(), Vec::new(), Vec::new(), None, None),
        };
    let resolved = resolve_account(workspace_id, aws_config, declared, locked_scan);
    Ok(ProwlerImportSettings {
        expected_account_id: resolved.expected_account_id,
        account_source: resolved.account_source,
        configured_aws_connector_account_id: resolved.configured_aws_connector_account_id,
        declared_account_id: resolved.declared_account_id,
        account_locked,
        expected_checks,
        expected_regions,
        expected_services,
        updated_by_member_id: updated_by,
        updated_at,
    })
}

pub async fn update_settings(
    connection: &mut PgConnection,
    member: &Member,
    aws_config: Option<&aws_connector::Config>,
    input: UpdateProwlerImportSettingsRequest,
) -> Result<ProwlerImportSettings, AppError> {
    lock_workspace_import(connection, &member.workspace_id).await?;

    let mut raw_checks = input.expected_checks;
    for rule_id in input.catalog_rule_ids {
        let trimmed = rule_id.trim();
        let entries = catalog::checks_for_catalog_rule(trimmed);
        if entries.is_empty() {
            return Err(invalid());
        }
        for entry in entries {
            raw_checks.push(entry.prowler_check_id.to_owned());
        }
    }

    let expected_checks = parser::normalize_scope_items(raw_checks);
    if !expected_checks
        .iter()
        .all(|item| parser::valid_check_id(item))
    {
        return Err(invalid());
    }
    let expected_regions = parser::normalize_scope_items(input.expected_regions);
    if !expected_regions
        .iter()
        .all(|item| versions::is_documented_aws_region(item))
    {
        return Err(invalid());
    }
    let expected_services = parser::normalize_scope_items(input.expected_services);
    if !expected_services
        .iter()
        .all(|item| parser::valid_service_name(item))
    {
        return Err(invalid());
    }

    let requested_account: Option<Option<String>> = match input.aws_account_id {
        None => None,
        Some(None) => Some(None),
        Some(Some(raw)) => {
            let trimmed = raw.trim();
            if !parser::valid_account_id(trimmed) {
                return Err(invalid());
            }
            Some(Some(trimmed.to_owned()))
        }
    };

    let existing_declared = sqlx::query_scalar::<_, Option<String>>(
        "SELECT aws_account_id FROM prowler_import_settings WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .flatten();

    let locked_scan = locked_scan_account(&mut *connection, &member.workspace_id).await?;

    let connector_account = aws_config
        .filter(|config| config.workspace() == member.workspace_id)
        .map(aws_connector::Config::account_id);

    let next_declared_account = if let Some(scan_account) = locked_scan.as_deref() {
        match requested_account {
            None => existing_declared,
            Some(None) => {
                return Err(conflict(ErrorCode::ProwlerAccountLocked));
            }
            Some(Some(account)) => {
                if account != scan_account {
                    return Err(conflict(ErrorCode::ProwlerAccountLocked));
                }
                Some(account)
            }
        }
    } else if let Some(connector_account) = connector_account {
        match requested_account {
            None => existing_declared,
            Some(None) => None,
            Some(Some(account)) => {
                if account != connector_account {
                    return Err(conflict(ErrorCode::ProwlerAccountManagedByAwsConnector));
                }
                Some(account)
            }
        }
    } else {
        match requested_account {
            None => existing_declared,
            Some(None) => None,
            Some(Some(account)) => Some(account),
        }
    };

    sqlx::query(
        "INSERT INTO prowler_import_settings
             (workspace_id, aws_account_id, expected_checks, expected_regions, expected_services,
              updated_by_member_id, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, statement_timestamp())
         ON CONFLICT (workspace_id) DO UPDATE SET
             aws_account_id = EXCLUDED.aws_account_id,
             expected_checks = EXCLUDED.expected_checks,
             expected_regions = EXCLUDED.expected_regions,
             expected_services = EXCLUDED.expected_services,
             updated_by_member_id = EXCLUDED.updated_by_member_id,
             updated_at = statement_timestamp()",
    )
    .bind(&member.workspace_id)
    .bind(next_declared_account)
    .bind(&expected_checks)
    .bind(&expected_regions)
    .bind(&expected_services)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "prowler_import_settings_updated",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    read_settings(connection, &member.workspace_id, aws_config).await
}

/// Resolves a versioned or unversioned catalog rule reference to its shipped catalog rule ID,
/// keeping only rules mapped to Prowler AWS scanner checks.
fn resolve_catalog_rule_id(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    test_catalog::rule_of(trimmed)
        .map(|rule| rule.rule.id)
        .or_else(|| {
            trimmed
                .split('@')
                .next()
                .and_then(|id| test_catalog::find(test_catalog::SHIPPED, id))
                .map(|rule| rule.rule.id)
        })
        .filter(|rule_id| !catalog::checks_for_catalog_rule(rule_id).is_empty())
}

/// Live-resolves all shipped catalog rule IDs linked to one control across:
/// (1) current revision `automatedRule`,
/// (2) adopted starter entries' `connector_tests`, and
/// (3) active `control_evidence_items` `rule`.
pub async fn control_catalog_rule_ids(
    connection: &mut PgConnection,
    workspace_id: &str,
    control_id: i64,
) -> Result<Vec<String>, AppError> {
    let library = library::shipped()?;
    let mut rules = BTreeSet::new();

    let automated_rule = sqlx::query_scalar::<_, Option<String>>(sqlx::AssertSqlSafe(format!(
        "SELECT COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'automatedRule'
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id = $1 AND c.id = $2"
    )))
    .bind(workspace_id)
    .bind(control_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .flatten();
    if let Some(raw) = automated_rule
        && let Some(rule_id) = resolve_catalog_rule_id(&raw)
    {
        rules.insert(rule_id.to_owned());
    }

    let adopted_entries = sqlx::query_scalar::<_, String>(
        "SELECT library_entry_id FROM control_adoption_entries
         WHERE workspace_id = $1 AND control_id = $2
           AND library_entry_id IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(control_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for entry_id in adopted_entries {
        if let Some(entry) = library.entry(&entry_id) {
            for rule_ref in &entry.connector_tests {
                if let Some(rule_id) = resolve_catalog_rule_id(rule_ref) {
                    rules.insert(rule_id.to_owned());
                }
            }
        }
    }

    let evidence_item_rules = sqlx::query_scalar::<_, String>(
        "SELECT latest.definition->>'rule' AS rule
         FROM control_evidence_items item
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status
             FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (item.workspace_id, item.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE item.workspace_id = $1 AND item.control_id = $2
           AND latest.status = 'active'
           AND latest.definition->>'rule' IS NOT NULL",
    )
    .bind(workspace_id)
    .bind(control_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    for rule_ref in evidence_item_rules {
        if let Some(rule_id) = resolve_catalog_rule_id(&rule_ref) {
            rules.insert(rule_id.to_owned());
        }
    }

    Ok(rules.into_iter().collect())
}

#[derive(FromRow)]
struct WorkspaceControlRow {
    id: i64,
    title: String,
    automated_rule: Option<String>,
}

/// Live-resolves all workspace controls mapped to each shipped catalog rule ID in 3 batched queries.
pub async fn workspace_controls_by_catalog_rule(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<HashMap<String, Vec<ProwlerCatalogMatchedControl>>, AppError> {
    let library = library::shipped()?;
    let controls = sqlx::query_as::<_, WorkspaceControlRow>(sqlx::AssertSqlSafe(format!(
        "SELECT c.id,
                COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'title' AS title,
                COALESCE(latest.definition, {ORIGINAL_DEFINITION})->>'automatedRule' AS automated_rule
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id = $1
         ORDER BY c.id"
    )))
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut titles_by_id: HashMap<i64, String> = HashMap::with_capacity(controls.len());
    let mut by_rule: HashMap<String, BTreeMap<i64, String>> = HashMap::new();
    for control in controls {
        titles_by_id.insert(control.id, control.title.clone());
        if let Some(raw) = control.automated_rule
            && let Some(rule_id) = resolve_catalog_rule_id(&raw)
        {
            by_rule
                .entry(rule_id.to_owned())
                .or_default()
                .insert(control.id, control.title);
        }
    }

    let adoptions = sqlx::query_as::<_, (i64, String)>(
        "SELECT control_id, library_entry_id FROM control_adoption_entries
         WHERE workspace_id = $1
           AND control_id IS NOT NULL
           AND library_entry_id IS NOT NULL",
    )
    .bind(workspace_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (control_id, entry_id) in adoptions {
        let Some(title) = titles_by_id.get(&control_id) else {
            continue;
        };
        if let Some(entry) = library.entry(&entry_id) {
            for rule_ref in &entry.connector_tests {
                if let Some(rule_id) = resolve_catalog_rule_id(rule_ref) {
                    by_rule
                        .entry(rule_id.to_owned())
                        .or_default()
                        .insert(control_id, title.clone());
                }
            }
        }
    }

    let active_items = sqlx::query_as::<_, (i64, String)>(
        "SELECT item.control_id, latest.definition->>'rule' AS rule
         FROM control_evidence_items item
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status
             FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (item.workspace_id, item.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE item.workspace_id = $1
           AND latest.status = 'active'
           AND latest.definition->>'rule' IS NOT NULL",
    )
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (control_id, rule_ref) in active_items {
        let Some(title) = titles_by_id.get(&control_id) else {
            continue;
        };
        if let Some(rule_id) = resolve_catalog_rule_id(&rule_ref) {
            by_rule
                .entry(rule_id.to_owned())
                .or_default()
                .insert(control_id, title.clone());
        }
    }

    Ok(by_rule
        .into_iter()
        .map(|(rule_id, entries)| {
            let matched = entries
                .into_iter()
                .map(|(id, title)| ProwlerCatalogMatchedControl {
                    control_id: id.to_string(),
                    title,
                })
                .collect();
            (rule_id, matched)
        })
        .collect())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ScopeCounts {
    finding_count: i32,
    passed_count: i32,
    failed_count: i32,
    muted_count: i32,
    insufficient_evidence_count: i32,
}

impl ScopeCounts {
    fn add_finding(&mut self, finding: &ParsedFinding) -> Result<(), AppError> {
        let inc = |value: &mut i32| -> Result<(), AppError> {
            *value = value
                .checked_add(1)
                .ok_or_else(|| AppError::internal(ErrorCode::ProwlerCountOverflow))?;
            Ok(())
        };
        inc(&mut self.finding_count)?;
        if finding.scanner_suppressed {
            inc(&mut self.muted_count)?;
        }
        match finding.reported_verdict {
            ReportedVerdict::Pass => inc(&mut self.passed_count)?,
            ReportedVerdict::Fail => inc(&mut self.failed_count)?,
            ReportedVerdict::InsufficientEvidence => inc(&mut self.insufficient_evidence_count)?,
        }
        Ok(())
    }

    fn raw_state_and_verdict(self) -> (AssessmentState, Option<ScopeVerdict>) {
        if self.finding_count == 0 {
            (AssessmentState::NotAssessed, None)
        } else if self.failed_count > 0 {
            (AssessmentState::Assessed, Some(ScopeVerdict::Failed))
        } else if self.insufficient_evidence_count > 0 {
            (
                AssessmentState::Assessed,
                Some(ScopeVerdict::InsufficientEvidence),
            )
        } else {
            (AssessmentState::Assessed, Some(ScopeVerdict::Passed))
        }
    }
}

/// Computed expected-scope assessment row ready for persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ComputedScopeAssessment {
    pub item_kind: ScopeItemKind,
    pub item_key: String,
    pub catalog_rule_id: Option<String>,
    pub assessment_state: AssessmentState,
    pub verdict: Option<ScopeVerdict>,
    pub finding_count: i32,
    pub passed_count: i32,
    pub failed_count: i32,
    pub muted_count: i32,
    pub insufficient_evidence_count: i32,
}

/// Evaluates all expected scope items (`check`, `region`, `service`, and `check_region` for
/// regional checks when both expected checks and expected regions are configured).
pub(crate) fn compute_scope_assessments(
    expected_checks: &[String],
    expected_regions: &[String],
    expected_services: &[String],
    findings: &[ParsedFinding],
) -> Result<Vec<ComputedScopeAssessment>, AppError> {
    let mut by_check: HashMap<&str, ScopeCounts> = HashMap::new();
    let mut by_region: HashMap<&str, ScopeCounts> = HashMap::new();
    let mut by_service: HashMap<&str, ScopeCounts> = HashMap::new();
    let mut by_check_region: HashMap<(&str, &str), ScopeCounts> = HashMap::new();

    for finding in findings {
        by_check
            .entry(finding.prowler_check_id.as_str())
            .or_default()
            .add_finding(finding)?;
        by_region
            .entry(finding.region.as_str())
            .or_default()
            .add_finding(finding)?;
        by_service
            .entry(finding.service.as_str())
            .or_default()
            .add_finding(finding)?;
        by_check_region
            .entry((finding.prowler_check_id.as_str(), finding.region.as_str()))
            .or_default()
            .add_finding(finding)?;
    }

    let mut rows = Vec::new();

    for check_id in expected_checks {
        let counts = by_check.get(check_id.as_str()).copied().unwrap_or_default();
        let (assessment_state, mut verdict) = counts.raw_state_and_verdict();
        if catalog::scope_kind_for(check_id) == ProwlerCheckScope::Regional
            && !expected_regions.is_empty()
            && assessment_state == AssessmentState::Assessed
            && verdict == Some(ScopeVerdict::Passed)
        {
            let missing_region = expected_regions.iter().any(|region| {
                by_check_region
                    .get(&(check_id.as_str(), region.as_str()))
                    .is_none_or(|pair_counts| pair_counts.finding_count == 0)
            });
            if missing_region {
                verdict = Some(ScopeVerdict::InsufficientEvidence);
            }
        }
        rows.push(ComputedScopeAssessment {
            item_kind: ScopeItemKind::Check,
            item_key: check_id.clone(),
            catalog_rule_id: catalog::find_check(check_id)
                .and_then(|e| e.catalog_rule_id)
                .map(str::to_owned),
            assessment_state,
            verdict,
            finding_count: counts.finding_count,
            passed_count: counts.passed_count,
            failed_count: counts.failed_count,
            muted_count: counts.muted_count,
            insufficient_evidence_count: counts.insufficient_evidence_count,
        });
    }

    for region in expected_regions {
        let counts = by_region.get(region.as_str()).copied().unwrap_or_default();
        let (assessment_state, verdict) = counts.raw_state_and_verdict();
        rows.push(ComputedScopeAssessment {
            item_kind: ScopeItemKind::Region,
            item_key: region.clone(),
            catalog_rule_id: None,
            assessment_state,
            verdict,
            finding_count: counts.finding_count,
            passed_count: counts.passed_count,
            failed_count: counts.failed_count,
            muted_count: counts.muted_count,
            insufficient_evidence_count: counts.insufficient_evidence_count,
        });
    }

    for service in expected_services {
        let counts = by_service
            .get(service.as_str())
            .copied()
            .unwrap_or_default();
        let (assessment_state, verdict) = counts.raw_state_and_verdict();
        rows.push(ComputedScopeAssessment {
            item_kind: ScopeItemKind::Service,
            item_key: service.clone(),
            catalog_rule_id: None,
            assessment_state,
            verdict,
            finding_count: counts.finding_count,
            passed_count: counts.passed_count,
            failed_count: counts.failed_count,
            muted_count: counts.muted_count,
            insufficient_evidence_count: counts.insufficient_evidence_count,
        });
    }

    if !expected_checks.is_empty() && !expected_regions.is_empty() {
        for check_id in expected_checks {
            if catalog::scope_kind_for(check_id) != ProwlerCheckScope::Regional {
                continue;
            }
            let catalog_rule_id = catalog::find_check(check_id)
                .and_then(|e| e.catalog_rule_id)
                .map(str::to_owned);
            for region in expected_regions {
                let counts = by_check_region
                    .get(&(check_id.as_str(), region.as_str()))
                    .copied()
                    .unwrap_or_default();
                let (assessment_state, verdict) = counts.raw_state_and_verdict();
                rows.push(ComputedScopeAssessment {
                    item_kind: ScopeItemKind::CheckRegion,
                    item_key: format!("{check_id}@{region}"),
                    catalog_rule_id: catalog_rule_id.clone(),
                    assessment_state,
                    verdict,
                    finding_count: counts.finding_count,
                    passed_count: counts.passed_count,
                    failed_count: counts.failed_count,
                    muted_count: counts.muted_count,
                    insufficient_evidence_count: counts.insufficient_evidence_count,
                });
            }
        }
    }

    Ok(rows)
}

/// Prepared state inside Tx2 before writing raw bytes to the evidence store and inserting rows.
pub enum PreparedScanImport {
    Duplicate(i64),
    Ready(ReadyScanImport),
}

pub struct ReadyScanImport {
    pub account_source: AccountSource,
    pub expected_checks: Vec<String>,
    pub expected_regions: Vec<String>,
    pub expected_services: Vec<String>,
    pub imported_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct LockedSettingsRow {
    aws_account_id: Option<String>,
    expected_checks: Vec<String>,
    expected_regions: Vec<String>,
    expected_services: Vec<String>,
}

/// Locks settings `FOR SHARE`, verifies the expected AWS account, checks for a byte-identical
/// duplicate scan, and validates `parsed.observed_at <= statement_timestamp()`.
pub async fn prepare_scan_import(
    connection: &mut PgConnection,
    workspace_id: &str,
    aws_config: Option<&aws_connector::Config>,
    parsed: &ParsedReport,
) -> Result<PreparedScanImport, AppError> {
    let settings = sqlx::query_as::<_, LockedSettingsRow>(
        "SELECT aws_account_id, expected_checks, expected_regions, expected_services
         FROM prowler_import_settings
         WHERE workspace_id = $1
         FOR SHARE",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let (declared, expected_checks, expected_regions, expected_services) = match settings {
        Some(row) => (
            row.aws_account_id,
            row.expected_checks,
            row.expected_regions,
            row.expected_services,
        ),
        None => (None, Vec::new(), Vec::new(), Vec::new()),
    };

    let locked_scan = locked_scan_account(&mut *connection, workspace_id).await?;
    let resolved = resolve_account(workspace_id, aws_config, declared, locked_scan);
    let Some(expected_account) = resolved.expected_account_id else {
        return Err(conflict(ErrorCode::ProwlerAccountNotConfigured));
    };
    if parsed.account_id != expected_account {
        return Err(ProwlerImportErrorBody::account_mismatch(
            parsed.account_id.clone(),
            expected_account,
        ));
    }

    let duplicate = sqlx::query_as::<_, (i64, Option<DateTime<Utc>>)>(
        "SELECT id, tombstoned_at FROM prowler_scan_imports
         WHERE workspace_id = $1 AND source_sha256 = $2",
    )
    .bind(workspace_id)
    .bind(&parsed.source_sha256)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if let Some((existing_id, tombstoned_at)) = duplicate {
        if tombstoned_at.is_some() {
            return Err(conflict(ErrorCode::EvidenceTombstoned));
        }
        return Ok(PreparedScanImport::Duplicate(existing_id));
    }

    let imported_at: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)?;
    if parsed.observed_at > imported_at {
        return Err(unprocessable(ErrorCode::ProwlerObservationInFuture));
    }

    Ok(PreparedScanImport::Ready(ReadyScanImport {
        account_source: resolved.account_source,
        expected_checks,
        expected_regions,
        expected_services,
        imported_at,
    }))
}

fn to_i32(value: usize) -> Result<i32, AppError> {
    i32::try_from(value).map_err(|_| AppError::internal(ErrorCode::ProwlerCountOverflow))
}

/// Inserts a new scan, its IAN-82 check results (in canonical subject order), its finding rows,
/// its expected-scope assessment rows, its pending framework tag suggestions, and its activity
/// event inside the caller's transaction.
pub async fn insert_scan_import(
    connection: &mut PgConnection,
    member: &Member,
    file_name: &str,
    parsed: &ParsedReport,
    ready: &ReadyScanImport,
) -> Result<i64, AppError> {
    let account_source = ready
        .account_source
        .as_stored_str()
        .ok_or_else(|| conflict(ErrorCode::ProwlerAccountNotConfigured))?;
    let source_size_bytes = to_i32(parsed.source_size_bytes)?;
    let finding_count = to_i32(parsed.finding_count())?;
    let passed_count = to_i32(parsed.passed_count)?;
    let failed_count = to_i32(parsed.failed_count)?;
    let muted_count = to_i32(parsed.muted_count)?;
    let insufficient_evidence_count = to_i32(parsed.insufficient_evidence_count)?;

    let scan_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO prowler_scan_imports (
             workspace_id, source_sha256, source_size_bytes, file_name, scanner_version,
             ocsf_schema_version, account_id, account_source, observed_from, observed_at,
             finding_count, passed_count, failed_count, muted_count, insufficient_evidence_count,
             expected_checks, expected_regions, expected_services, imported_by_member_id,
             imported_at
         )
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(&parsed.source_sha256)
    .bind(source_size_bytes)
    .bind(file_name)
    .bind(parsed.scanner_version)
    .bind(parsed.ocsf_schema_version)
    .bind(&parsed.account_id)
    .bind(account_source)
    .bind(parsed.observed_from)
    .bind(parsed.observed_at)
    .bind(finding_count)
    .bind(passed_count)
    .bind(failed_count)
    .bind(muted_count)
    .bind(insufficient_evidence_count)
    .bind(&ready.expected_checks)
    .bind(&ready.expected_regions)
    .bind(&ready.expected_services)
    .bind(&member.member_id)
    .bind(ready.imported_at)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    // Build IAN-82 check results and record in canonical `(rule_id, target_id, finding_index)`
    // order so subject advisory locks in `exception_coverage` are always taken consistently.
    let mut prepared_checks: Vec<(usize, imported::ImportedCheckResult)> = parsed
        .findings
        .iter()
        .enumerate()
        .map(|(idx, finding)| {
            (
                idx,
                check_identity::build_check_result_for_parsed(parsed, finding),
            )
        })
        .collect();
    prepared_checks.sort_by(|(idx_a, res_a), (idx_b, res_b)| {
        let col_a = res_a.collection();
        let col_b = res_b.collection();
        (&col_a.rule.id, &col_a.target.id, *idx_a).cmp(&(&col_b.rule.id, &col_b.target.id, *idx_b))
    });

    let mut check_ids = vec![String::new(); parsed.findings.len()];
    for (idx, result) in &prepared_checks {
        let check_id = imported::record_in_tx(connection, &member.workspace_id, result)
            .await
            .map_err(|_| {
                tracing::error!(
                    code = ErrorCode::ProwlerCheckRecordFailed.as_str(),
                    "Failed to record imported Prowler check result"
                );
                AppError::internal(ErrorCode::ProwlerCheckRecordFailed)
            })?;
        check_ids[*idx] = check_id;
    }

    let mut finding_indices = Vec::with_capacity(parsed.findings.len());
    let mut finding_uids = Vec::with_capacity(parsed.findings.len());
    let mut prowler_check_ids = Vec::with_capacity(parsed.findings.len());
    let mut catalog_rule_ids = Vec::with_capacity(parsed.findings.len());
    let mut catalog_rule_versions = Vec::with_capacity(parsed.findings.len());
    let mut regions = Vec::with_capacity(parsed.findings.len());
    let mut services = Vec::with_capacity(parsed.findings.len());
    let mut resource_ids = Vec::with_capacity(parsed.findings.len());
    let mut resource_types = Vec::with_capacity(parsed.findings.len());
    let mut check_titles = Vec::with_capacity(parsed.findings.len());
    let mut observed_ats = Vec::with_capacity(parsed.findings.len());
    let mut raw_status_codes = Vec::with_capacity(parsed.findings.len());
    let mut scanner_suppresseds = Vec::with_capacity(parsed.findings.len());
    let mut suppression_notes = Vec::with_capacity(parsed.findings.len());
    let mut reported_verdicts = Vec::with_capacity(parsed.findings.len());

    for finding in &parsed.findings {
        finding_indices.push(to_i32(finding.finding_index)?);
        finding_uids.push(finding.finding_uid.as_str());
        prowler_check_ids.push(finding.prowler_check_id.as_str());
        catalog_rule_ids.push(finding.catalog_rule_id);
        catalog_rule_versions.push(finding.catalog_rule_version);
        regions.push(finding.region.as_str());
        services.push(finding.service.as_str());
        resource_ids.push(finding.resource_id.as_str());
        resource_types.push(finding.resource_type.as_deref());
        check_titles.push(finding.check_title.as_str());
        observed_ats.push(finding.observed_at);
        raw_status_codes.push(finding.raw_status_code.as_str());
        scanner_suppresseds.push(finding.scanner_suppressed);
        suppression_notes.push(finding.suppression_note.as_deref());
        reported_verdicts.push(finding.reported_verdict.as_str());
    }

    sqlx::query(
        "INSERT INTO prowler_scan_findings (
             workspace_id, scan_id, finding_index, finding_uid, prowler_check_id,
             catalog_rule_id, catalog_rule_version, region, service, resource_id,
             resource_type, check_title, observed_at, raw_status_code,
             scanner_suppressed, suppression_note, reported_verdict, check_id
         )
         SELECT $1, $2, t.finding_index, t.finding_uid, t.prowler_check_id,
                t.catalog_rule_id, t.catalog_rule_version, t.region, t.service, t.resource_id,
                t.resource_type, t.check_title, t.observed_at, t.raw_status_code,
                t.scanner_suppressed, t.suppression_note, t.reported_verdict, t.check_id
         FROM UNNEST(
             $3::integer[], $4::text[], $5::text[], $6::text[], $7::text[],
             $8::text[], $9::text[], $10::text[], $11::text[], $12::text[],
             $13::timestamptz[], $14::text[], $15::boolean[], $16::text[],
             $17::text[], $18::text[]
         ) AS t(
             finding_index, finding_uid, prowler_check_id, catalog_rule_id, catalog_rule_version,
             region, service, resource_id, resource_type, check_title,
             observed_at, raw_status_code, scanner_suppressed, suppression_note,
             reported_verdict, check_id
         )",
    )
    .bind(&member.workspace_id)
    .bind(scan_id)
    .bind(&finding_indices)
    .bind(&finding_uids)
    .bind(&prowler_check_ids)
    .bind(&catalog_rule_ids)
    .bind(&catalog_rule_versions)
    .bind(&regions)
    .bind(&services)
    .bind(&resource_ids)
    .bind(&resource_types)
    .bind(&check_titles)
    .bind(&observed_ats)
    .bind(&raw_status_codes)
    .bind(&scanner_suppresseds)
    .bind(&suppression_notes)
    .bind(&reported_verdicts)
    .bind(&check_ids)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;

    let assessments = compute_scope_assessments(
        &ready.expected_checks,
        &ready.expected_regions,
        &ready.expected_services,
        &parsed.findings,
    )?;
    if !assessments.is_empty() {
        let mut item_kinds = Vec::with_capacity(assessments.len());
        let mut item_keys = Vec::with_capacity(assessments.len());
        let mut scope_catalog_rules = Vec::with_capacity(assessments.len());
        let mut assessment_states = Vec::with_capacity(assessments.len());
        let mut verdicts = Vec::with_capacity(assessments.len());
        let mut scope_finding_counts = Vec::with_capacity(assessments.len());
        let mut scope_passed_counts = Vec::with_capacity(assessments.len());
        let mut scope_failed_counts = Vec::with_capacity(assessments.len());
        let mut scope_muted_counts = Vec::with_capacity(assessments.len());
        let mut scope_insufficient_counts = Vec::with_capacity(assessments.len());

        for item in &assessments {
            item_kinds.push(item.item_kind.as_str());
            item_keys.push(item.item_key.as_str());
            scope_catalog_rules.push(item.catalog_rule_id.as_deref());
            assessment_states.push(item.assessment_state.as_str());
            verdicts.push(item.verdict.map(ScopeVerdict::as_str));
            scope_finding_counts.push(item.finding_count);
            scope_passed_counts.push(item.passed_count);
            scope_failed_counts.push(item.failed_count);
            scope_muted_counts.push(item.muted_count);
            scope_insufficient_counts.push(item.insufficient_evidence_count);
        }

        sqlx::query(
            "INSERT INTO prowler_scan_scope_assessments (
                 workspace_id, scan_id, item_kind, item_key, catalog_rule_id,
                 assessment_state, verdict, finding_count, passed_count, failed_count,
                 muted_count, insufficient_evidence_count
             )
             SELECT $1, $2, t.item_kind, t.item_key, t.catalog_rule_id,
                    t.assessment_state, t.verdict, t.finding_count, t.passed_count,
                    t.failed_count, t.muted_count, t.insufficient_evidence_count
             FROM UNNEST(
                 $3::text[], $4::text[], $5::text[], $6::text[], $7::text[],
                 $8::integer[], $9::integer[], $10::integer[], $11::integer[], $12::integer[]
             ) AS t(
                 item_kind, item_key, catalog_rule_id, assessment_state, verdict,
                 finding_count, passed_count, failed_count, muted_count,
                 insufficient_evidence_count
             )",
        )
        .bind(&member.workspace_id)
        .bind(scan_id)
        .bind(&item_kinds)
        .bind(&item_keys)
        .bind(&scope_catalog_rules)
        .bind(&assessment_states)
        .bind(&verdicts)
        .bind(&scope_finding_counts)
        .bind(&scope_passed_counts)
        .bind(&scope_failed_counts)
        .bind(&scope_muted_counts)
        .bind(&scope_insufficient_counts)
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }

    if !parsed.framework_suggestions.is_empty() {
        let rows: Vec<SuggestionInsertRow<'_>> = parsed
            .framework_suggestions
            .iter()
            .map(|suggestion| SuggestionInsertRow {
                prowler_check_ids: &suggestion.prowler_check_ids,
                framework: suggestion.framework.as_str(),
                source_framework_key: &suggestion.source_framework_key,
                source_requirement_code: &suggestion.source_requirement_code,
                suggested_pack_framework: suggestion.suggested_pack_framework,
                suggested_pack_edition: suggestion.suggested_pack_edition,
                suggested_requirement_identifier: &suggestion.suggested_requirement_identifier,
            })
            .collect();

        sqlx::query(
            "INSERT INTO prowler_framework_tag_suggestions (
                 workspace_id, scan_id, prowler_check_ids, framework, source_framework_key,
                 source_requirement_code, suggested_pack_framework, suggested_pack_edition,
                 suggested_requirement_identifier
             )
             SELECT $1, $2, t.prowler_check_ids, t.framework, t.source_framework_key,
                    t.source_requirement_code, t.suggested_pack_framework,
                    t.suggested_pack_edition, t.suggested_requirement_identifier
             FROM jsonb_to_recordset($3::jsonb) AS t(
                 prowler_check_ids text[],
                 framework text,
                 source_framework_key text,
                 source_requirement_code text,
                 suggested_pack_framework text,
                 suggested_pack_edition text,
                 suggested_requirement_identifier text
             )",
        )
        .bind(&member.workspace_id)
        .bind(scan_id)
        .bind(Json(&rows))
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }

    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "prowler_scan_imported",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    Ok(scan_id)
}

pub async fn list_scans(
    connection: &mut PgConnection,
    workspace_id: &str,
    after: Option<&str>,
) -> Result<(Vec<ProwlerScanImportSummary>, Option<String>), AppError> {
    let cursor = match after {
        None => None,
        Some(raw) => {
            let cursor_id = positive_id(raw)?;
            let row = sqlx::query_as::<_, (DateTime<Utc>, i64)>(
                "SELECT observed_at, id FROM prowler_scan_imports
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(workspace_id)
            .bind(cursor_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(invalid)?;
            Some(row)
        }
    };

    let mut rows = sqlx::query_as::<_, ProwlerScanImportSummary>(sqlx::AssertSqlSafe(format!(
        "{SCAN_SUMMARY_SELECT}
         WHERE ($2::timestamptz IS NULL OR (observed_at, ranked.id) < ($2, $3))
         ORDER BY observed_at DESC, ranked.id DESC
         LIMIT $4"
    )))
    .bind(workspace_id)
    .bind(cursor.map(|(observed_at, _)| observed_at))
    .bind(cursor.map(|(_, id)| id))
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_after = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };
    Ok((rows, next_after))
}

#[derive(FromRow)]
struct ScopeAssessmentRow {
    item_kind: ScopeItemKind,
    item_key: String,
    catalog_rule_id: Option<String>,
    assessment_state: AssessmentState,
    verdict: Option<ScopeVerdict>,
    finding_count: i32,
    passed_count: i32,
    failed_count: i32,
    muted_count: i32,
    insufficient_evidence_count: i32,
    excepted_count: i32,
}

fn enrich_scope_assessments(rows: Vec<ScopeAssessmentRow>) -> Vec<ProwlerScopeAssessmentView> {
    let mut checks_missing_region: BTreeSet<&str> = BTreeSet::new();
    for row in &rows {
        if row.item_kind == ScopeItemKind::CheckRegion
            && row.assessment_state == AssessmentState::NotAssessed
            && let Some((check_id, _)) = row.item_key.split_once('@')
        {
            checks_missing_region.insert(check_id);
        }
    }

    rows.iter()
        .map(|row| {
            let unexcepted_failed = row.failed_count.saturating_sub(row.excepted_count);
            let missing_expected_region = row.item_kind == ScopeItemKind::Check
                && checks_missing_region.contains(row.item_key.as_str());
            let effective_verdict = match row.assessment_state {
                AssessmentState::NotAssessed => None,
                AssessmentState::Assessed => {
                    if unexcepted_failed > 0 {
                        Some(EffectiveVerdict::Failed)
                    } else if row.verdict == Some(ScopeVerdict::InsufficientEvidence)
                        || row.insufficient_evidence_count > 0
                        || missing_expected_region
                    {
                        Some(EffectiveVerdict::InsufficientEvidence)
                    } else if row.excepted_count > 0 {
                        Some(EffectiveVerdict::Excepted)
                    } else {
                        Some(EffectiveVerdict::Passed)
                    }
                }
            };
            ProwlerScopeAssessmentView {
                item_kind: row.item_kind,
                item_key: row.item_key.clone(),
                catalog_rule_id: row.catalog_rule_id.clone(),
                assessment_state: row.assessment_state,
                verdict: row.verdict,
                effective_verdict,
                finding_count: row.finding_count,
                passed_count: row.passed_count,
                failed_count: row.failed_count,
                muted_count: row.muted_count,
                excepted_count: row.excepted_count,
                insufficient_evidence_count: row.insufficient_evidence_count,
            }
        })
        .collect()
}

async fn load_scan_scope_assessments(
    connection: &mut PgConnection,
    workspace_id: &str,
    scan_id: i64,
    only_catalog_rules: Option<&[String]>,
) -> Result<Vec<ProwlerScopeAssessmentView>, AppError> {
    let filter_clause = if only_catalog_rules.is_some() {
        "AND a.item_kind IN ('check', 'check_region') AND a.catalog_rule_id = ANY($3)"
    } else {
        ""
    };
    let sql = format!(
        "SELECT a.item_kind,
                a.item_key,
                a.catalog_rule_id,
                a.assessment_state,
                a.verdict,
                a.finding_count,
                a.passed_count,
                a.failed_count,
                a.muted_count,
                a.insufficient_evidence_count,
                COALESCE((
                    SELECT count(*)::integer
                    FROM prowler_scan_findings f
                    WHERE f.workspace_id = a.workspace_id
                      AND f.scan_id = a.scan_id
                      AND {ACTIVE_EXCEPTION_SQL}
                      AND (
                          (a.item_kind = 'check' AND f.prowler_check_id = a.item_key)
                          OR (a.item_kind = 'region' AND f.region = a.item_key)
                          OR (a.item_kind = 'service' AND f.service = a.item_key)
                          OR (a.item_kind = 'check_region' AND (f.prowler_check_id || '@' || f.region) = a.item_key)
                      )
                ), 0) AS excepted_count
         FROM prowler_scan_scope_assessments a
         WHERE a.workspace_id = $1 AND a.scan_id = $2
           {filter_clause}
         ORDER BY CASE a.item_kind
                      WHEN 'check' THEN 0
                      WHEN 'region' THEN 1
                      WHEN 'service' THEN 2
                      ELSE 3
                  END,
                  a.item_key"
    );
    let rows = if let Some(rule_ids) = only_catalog_rules {
        sqlx::query_as::<_, ScopeAssessmentRow>(sqlx::AssertSqlSafe(&sql[..]))
            .bind(workspace_id)
            .bind(scan_id)
            .bind(rule_ids)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)?
    } else {
        sqlx::query_as::<_, ScopeAssessmentRow>(sqlx::AssertSqlSafe(&sql[..]))
            .bind(workspace_id)
            .bind(scan_id)
            .fetch_all(connection)
            .await
            .map_err(errors::database_unavailable)?
    };
    Ok(enrich_scope_assessments(rows))
}

pub struct ScanDetailData {
    pub import: ProwlerScanImportSummary,
    pub scope_assessments: Vec<ProwlerScopeAssessmentView>,
    pub framework_suggestions: ProwlerFrameworkSuggestionCounts,
}

pub async fn read_scan_detail(
    connection: &mut PgConnection,
    workspace_id: &str,
    scan_id: i64,
) -> Result<ScanDetailData, AppError> {
    let import = sqlx::query_as::<_, ProwlerScanImportSummary>(sqlx::AssertSqlSafe(format!(
        "{SCAN_SUMMARY_SELECT} WHERE ranked.id = $2"
    )))
    .bind(workspace_id)
    .bind(scan_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let scope_assessments =
        load_scan_scope_assessments(connection, workspace_id, scan_id, None).await?;

    let framework_suggestions = sqlx::query_as::<_, ProwlerFrameworkSuggestionCounts>(
        "SELECT count(*) AS total,
                count(*) FILTER (WHERE status = 'pending') AS pending,
                count(*) FILTER (WHERE status = 'confirmed') AS confirmed,
                count(*) FILTER (WHERE status = 'dismissed') AS dismissed
         FROM prowler_framework_tag_suggestions
         WHERE workspace_id = $1 AND scan_id = $2",
    )
    .bind(workspace_id)
    .bind(scan_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(ScanDetailData {
        import,
        scope_assessments,
        framework_suggestions,
    })
}

pub async fn read_scan_source_meta(
    connection: &mut PgConnection,
    workspace_id: &str,
    scan_id: i64,
) -> Result<(String, String), AppError> {
    let (source_sha256, file_name, tombstoned_at) =
        sqlx::query_as::<_, (String, String, Option<DateTime<Utc>>)>(
            "SELECT source_sha256, file_name, tombstoned_at FROM prowler_scan_imports
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(workspace_id)
        .bind(scan_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    if tombstoned_at.is_some() {
        return Err(conflict(ErrorCode::EvidenceTombstoned));
    }
    Ok((source_sha256, file_name))
}

/// Records an audit event when an admitted member downloads a raw Prowler scan report.
pub(crate) async fn record_source_download_event(
    connection: &mut PgConnection,
    member: &Member,
) -> Result<(), AppError> {
    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "prowler_scan_source_downloaded",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

#[derive(FromRow)]
struct FindingRow {
    id: String,
    scan_id: String,
    finding_index: i32,
    finding_uid: String,
    prowler_check_id: String,
    catalog_rule_id: Option<String>,
    catalog_rule_version: Option<String>,
    region: String,
    service: String,
    resource_id: String,
    resource_type: Option<String>,
    check_title: String,
    observed_at: DateTime<Utc>,
    raw_status_code: String,
    scanner_suppressed: bool,
    suppression_note: Option<String>,
    reported_verdict: ReportedVerdict,
    exception_active: bool,
    superseded: bool,
    superseded_by_scan_id: Option<String>,
    check_id: String,
}

impl From<FindingRow> for ProwlerFindingView {
    fn from(row: FindingRow) -> Self {
        let (effective_verdict, counts_as_failure) = match row.reported_verdict {
            ReportedVerdict::Pass => (EffectiveVerdict::Passed, false),
            ReportedVerdict::InsufficientEvidence => {
                (EffectiveVerdict::InsufficientEvidence, false)
            }
            ReportedVerdict::Fail if row.exception_active => (EffectiveVerdict::Excepted, false),
            ReportedVerdict::Fail => (EffectiveVerdict::Failed, true),
        };
        Self {
            id: row.id,
            scan_id: row.scan_id,
            finding_index: row.finding_index,
            finding_uid: row.finding_uid,
            prowler_check_id: row.prowler_check_id,
            catalog_rule_id: row.catalog_rule_id,
            catalog_rule_version: row.catalog_rule_version,
            region: row.region,
            service: row.service,
            resource_id: row.resource_id,
            resource_type: row.resource_type,
            check_title: row.check_title,
            observed_at: row.observed_at,
            raw_status_code: row.raw_status_code,
            scanner_suppressed: row.scanner_suppressed,
            suppression_note: row.suppression_note,
            reported_verdict: row.reported_verdict,
            exception_active: row.exception_active,
            effective_verdict,
            counts_as_failure,
            superseded: row.superseded,
            superseded_by_scan_id: row.superseded_by_scan_id,
            check_id: row.check_id,
        }
    }
}

fn validate_optional_filter(value: Option<String>) -> Result<Option<String>, AppError> {
    match value {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(invalid());
            }
            Ok(Some(trimmed.to_owned()))
        }
    }
}

pub async fn list_scan_findings(
    connection: &mut PgConnection,
    member: &Member,
    scan_id: i64,
    query: ListFindingsQuery,
) -> Result<(Vec<ProwlerFindingView>, Option<String>), AppError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM prowler_scan_imports WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(&member.workspace_id)
    .bind(scan_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(not_found());
    }

    let check_filter = validate_optional_filter(query.check_id)?;
    let region_filter = validate_optional_filter(query.region)?;
    let service_filter = validate_optional_filter(query.service)?;
    let verdict_filter = query.verdict.map(ReportedVerdict::as_str);

    let control_rule_ids: Option<Vec<String>> = match query.control_id.as_deref() {
        None => None,
        Some(raw) => {
            let control_id = positive_id(raw)?;
            require_control(&mut *connection, member, control_id, false).await?;
            Some(
                control_catalog_rule_ids(&mut *connection, &member.workspace_id, control_id)
                    .await?,
            )
        }
    };

    let after_index = match query.after.as_deref() {
        None => None,
        Some(raw) => {
            let cursor_id = positive_id(raw)?;
            let idx = sqlx::query_scalar::<_, i32>(
                "SELECT finding_index FROM prowler_scan_findings
                 WHERE workspace_id = $1 AND scan_id = $2 AND id = $3",
            )
            .bind(&member.workspace_id)
            .bind(scan_id)
            .bind(cursor_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(invalid)?;
            Some(idx)
        }
    };

    if control_rule_ids.as_ref().is_some_and(Vec::is_empty) {
        return Ok((Vec::new(), None));
    }

    let latest_scope =
        latest_scan_not_assessed_scope(&mut *connection, &member.workspace_id, scan_id).await?;

    let mut rows = sqlx::query_as::<_, FindingRow>(sqlx::AssertSqlSafe(format!(
        "WITH ranked AS (
             SELECT f.*,
                    FIRST_VALUE(f.scan_id) OVER (
                        PARTITION BY f.workspace_id, f.prowler_check_id, f.region, f.resource_id
                        ORDER BY f.observed_at DESC, f.scan_id DESC, f.id DESC
                    ) AS latest_scan_id
             FROM prowler_scan_findings f
             WHERE f.workspace_id = $1
         ),
         effective AS (
             SELECT f.*,
                    (
                        $11::bigint IS NOT NULL
                        AND f.scan_id <> $11
                        AND (
                            f.prowler_check_id = ANY($12)
                            OR (f.prowler_check_id || '@' || f.region) = ANY($13)
                            OR f.service = ANY($14)
                        )
                    ) AS superseded_by_scope
             FROM ranked f
         )
         SELECT f.id::text AS id,
                f.scan_id::text AS scan_id,
                f.finding_index,
                f.finding_uid,
                f.prowler_check_id,
                f.catalog_rule_id,
                f.catalog_rule_version,
                f.region,
                f.service,
                f.resource_id,
                f.resource_type,
                f.check_title,
                f.observed_at,
                f.raw_status_code,
                f.scanner_suppressed,
                f.suppression_note,
                f.reported_verdict,
                {ACTIVE_EXCEPTION_SQL} AS exception_active,
                (f.scan_id <> f.latest_scan_id OR f.superseded_by_scope) AS superseded,
                CASE
                    WHEN f.superseded_by_scope THEN ($11::bigint)::text
                    WHEN f.scan_id <> f.latest_scan_id THEN f.latest_scan_id::text
                END AS superseded_by_scan_id,
                f.check_id
         FROM effective f
         WHERE f.scan_id = $2
           AND ($3::text IS NULL OR f.prowler_check_id = $3)
           AND ($4::text IS NULL OR f.region = $4)
           AND ($5::text IS NULL OR f.service = $5)
           AND ($6::text IS NULL OR f.reported_verdict = $6)
           AND ($7::boolean IS NULL OR f.scanner_suppressed = $7)
           AND ($8::text[] IS NULL OR f.catalog_rule_id = ANY($8))
           AND ($9::integer IS NULL OR f.finding_index > $9)
         ORDER BY f.finding_index ASC, f.id ASC
         LIMIT $10"
    )))
    .bind(&member.workspace_id)
    .bind(scan_id)
    .bind(check_filter)
    .bind(region_filter)
    .bind(service_filter)
    .bind(verdict_filter)
    .bind(query.suppressed)
    .bind(control_rule_ids)
    .bind(after_index)
    .bind((PAGE_SIZE + 1) as i64)
    .bind(latest_scope.latest_scan_id)
    .bind(&latest_scope.checks)
    .bind(&latest_scope.check_regions)
    .bind(&latest_scope.services)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_after = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };
    Ok((
        rows.into_iter().map(ProwlerFindingView::from).collect(),
        next_after,
    ))
}

/// The workspace's latest imported Prowler scan and its `not_assessed` scope items, used to
/// compute `superseded_by_scope` for earlier scans' findings.
pub struct LatestScanNotAssessedScope {
    pub latest_scan_id: Option<i64>,
    pub checks: Vec<String>,
    pub check_regions: Vec<String>,
    pub services: Vec<String>,
}

/// Computes the `not_assessed` scope items of the workspace's latest scan across the whole
/// workspace so cross-scan views (such as engagement evidence candidates) apply the same
/// `superseded_by_scope` rule as `list_scan_findings` and `read_control_prowler_findings`.
pub async fn workspace_latest_not_assessed_scope(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<LatestScanNotAssessedScope, AppError> {
    let latest_scan_id = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM prowler_scan_imports
         WHERE workspace_id = $1
         ORDER BY observed_at DESC, id DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(latest_id) = latest_scan_id else {
        return Ok(LatestScanNotAssessedScope {
            latest_scan_id: None,
            checks: Vec::new(),
            check_regions: Vec::new(),
            services: Vec::new(),
        });
    };

    not_assessed_scope_for_scan(connection, workspace_id, latest_id).await
}

/// Computes the `not_assessed` scope items of the workspace's latest scan so `list_scan_findings`
/// applies the same `superseded_by_scope` rule as `read_control_prowler_findings`.
async fn latest_scan_not_assessed_scope(
    connection: &mut PgConnection,
    workspace_id: &str,
    viewing_scan_id: i64,
) -> Result<LatestScanNotAssessedScope, AppError> {
    let latest_scan_id = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM prowler_scan_imports
         WHERE workspace_id = $1
         ORDER BY observed_at DESC, id DESC
         LIMIT 1",
    )
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let Some(latest_id) = latest_scan_id.filter(|latest| *latest != viewing_scan_id) else {
        return Ok(LatestScanNotAssessedScope {
            latest_scan_id,
            checks: Vec::new(),
            check_regions: Vec::new(),
            services: Vec::new(),
        });
    };

    not_assessed_scope_for_scan(connection, workspace_id, latest_id).await
}

async fn not_assessed_scope_for_scan(
    connection: &mut PgConnection,
    workspace_id: &str,
    latest_id: i64,
) -> Result<LatestScanNotAssessedScope, AppError> {
    let mut checks = BTreeSet::new();
    let mut check_regions = BTreeSet::new();
    let mut services = BTreeSet::new();

    let stored = sqlx::query_as::<_, (ScopeItemKind, String)>(
        "SELECT item_kind, item_key
         FROM prowler_scan_scope_assessments
         WHERE workspace_id = $1
           AND scan_id = $2
           AND assessment_state = 'not_assessed'
           AND item_kind IN ('check', 'check_region')",
    )
    .bind(workspace_id)
    .bind(latest_id)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    for (kind, key) in stored {
        match kind {
            ScopeItemKind::Check => {
                checks.insert(key);
            }
            ScopeItemKind::CheckRegion => {
                check_regions.insert(key);
            }
            ScopeItemKind::Region | ScopeItemKind::Service => {}
        }
    }

    let (expected_checks, expected_regions, expected_services) =
        sqlx::query_as::<_, (Vec<String>, Vec<String>, Vec<String>)>(
            "SELECT expected_checks, expected_regions, expected_services
             FROM prowler_import_settings
             WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .unwrap_or_default();

    if !expected_checks.is_empty() || !expected_regions.is_empty() || !expected_services.is_empty()
    {
        let observed = sqlx::query_as::<_, (String, String, String)>(
            "SELECT DISTINCT prowler_check_id, region, service
             FROM prowler_scan_findings
             WHERE workspace_id = $1 AND scan_id = $2",
        )
        .bind(workspace_id)
        .bind(latest_id)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?;

        let mut assessed_checks: HashSet<&str> = HashSet::new();
        let mut assessed_check_regions: HashSet<(&str, &str)> = HashSet::new();
        let mut assessed_services: HashSet<&str> = HashSet::new();
        for (check_id, region, service) in &observed {
            assessed_checks.insert(check_id.as_str());
            assessed_check_regions.insert((check_id.as_str(), region.as_str()));
            assessed_services.insert(service.as_str());
        }

        for check_id in &expected_checks {
            if !assessed_checks.contains(check_id.as_str()) {
                checks.insert(check_id.clone());
            }
            if catalog::scope_kind_for(check_id) == ProwlerCheckScope::Regional {
                for region in &expected_regions {
                    if !assessed_check_regions.contains(&(check_id.as_str(), region.as_str())) {
                        check_regions.insert(format!("{check_id}@{region}"));
                    }
                }
            }
        }

        if !expected_regions.is_empty() {
            for entry in catalog::PROWLER_AWS_CATALOG {
                if entry.scope_kind != ProwlerCheckScope::Regional {
                    continue;
                }
                for region in &expected_regions {
                    if !assessed_check_regions.contains(&(entry.prowler_check_id, region.as_str()))
                    {
                        check_regions.insert(format!("{}@{region}", entry.prowler_check_id));
                    }
                }
            }
        }

        for service in &expected_services {
            if !assessed_services.contains(service.as_str()) {
                services.insert(service.clone());
            }
        }
    }

    Ok(LatestScanNotAssessedScope {
        latest_scan_id: Some(latest_id),
        checks: checks.into_iter().collect(),
        check_regions: check_regions.into_iter().collect(),
        services: services.into_iter().collect(),
    })
}

#[derive(FromRow)]
struct VerificationRow {
    source_sha256: String,
    finding_index: i32,
    finding_uid: String,
    scanner_version: String,
    ocsf_schema_version: String,
    account_id: String,
    prowler_check_id: String,
    region: String,
    service: String,
    resource_id: String,
    observed_at: DateTime<Utc>,
    raw_status_code: String,
    scanner_suppressed: bool,
    reported_verdict: ReportedVerdict,
    check_id: String,
}

pub async fn read_finding_verification(
    connection: &mut PgConnection,
    workspace_id: &str,
    scan_id: i64,
    finding_id: i64,
) -> Result<FindingVerificationReceipt, AppError> {
    let row = sqlx::query_as::<_, VerificationRow>(
        "SELECT s.source_sha256,
                f.finding_index,
                f.finding_uid,
                s.scanner_version,
                s.ocsf_schema_version,
                s.account_id,
                f.prowler_check_id,
                f.region,
                f.service,
                f.resource_id,
                f.observed_at,
                f.raw_status_code,
                f.scanner_suppressed,
                f.reported_verdict,
                f.check_id
         FROM prowler_scan_findings f
         JOIN prowler_scan_imports s
           ON (s.workspace_id, s.id) = (f.workspace_id, f.scan_id)
         WHERE f.workspace_id = $1 AND f.scan_id = $2 AND f.id = $3",
    )
    .bind(workspace_id)
    .bind(scan_id)
    .bind(finding_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    Ok(FindingVerificationReceipt {
        format: VERIFICATION_FORMAT_V1.to_owned(),
        finding: FindingVerificationTarget {
            source_digest: format!("sha256:{}", row.source_sha256),
            finding_index: row.finding_index,
            finding_uid: row.finding_uid,
            scanner_version: row.scanner_version,
            ocsf_schema_version: row.ocsf_schema_version,
            account_id: row.account_id,
            prowler_check_id: row.prowler_check_id,
            region: row.region,
            service: row.service,
            resource_id: row.resource_id,
            observed_at: row.observed_at,
            raw_status_code: row.raw_status_code,
            scanner_suppressed: row.scanner_suppressed,
            reported_verdict: row.reported_verdict,
            check_id: row.check_id,
        },
    })
}

pub struct ControlFindingsData {
    pub catalog_rule_ids: Vec<String>,
    pub summary: ProwlerControlFindingsSummary,
    pub scope_assessments: Vec<ProwlerScopeAssessmentView>,
    pub findings: Vec<ProwlerFindingView>,
    pub next_after: Option<String>,
}

#[derive(FromRow)]
struct ControlSummaryRow {
    passing_count: i64,
    failing_count: i64,
    excepted_count: i64,
    insufficient_evidence_count: i64,
}

pub async fn read_control_prowler_findings(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    query: ControlProwlerFindingsQuery,
) -> Result<ControlFindingsData, AppError> {
    require_control(&mut *connection, member, control_id, false).await?;

    let catalog_rule_ids =
        control_catalog_rule_ids(&mut *connection, &member.workspace_id, control_id).await?;

    let cursor = match query.after.as_deref() {
        None => None,
        Some(raw) => {
            let cursor_id = positive_id(raw)?;
            if catalog_rule_ids.is_empty() {
                return Err(invalid());
            }
            let row = sqlx::query_as::<_, (DateTime<Utc>, i64, i64)>(
                "SELECT observed_at, scan_id, id FROM prowler_scan_findings
                 WHERE workspace_id = $1 AND id = $2 AND catalog_rule_id = ANY($3)",
            )
            .bind(&member.workspace_id)
            .bind(cursor_id)
            .bind(&catalog_rule_ids)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?
            .ok_or_else(invalid)?;
            Some(row)
        }
    };

    if catalog_rule_ids.is_empty() {
        return Ok(ControlFindingsData {
            catalog_rule_ids,
            summary: ProwlerControlFindingsSummary {
                passing_count: 0,
                failing_count: 0,
                excepted_count: 0,
                insufficient_evidence_count: 0,
                not_assessed_count: 0,
                has_passing_evidence: false,
            },
            scope_assessments: Vec::new(),
            findings: Vec::new(),
            next_after: None,
        });
    }

    let latest_scan_id = sqlx::query_scalar::<_, i64>(
        "SELECT id FROM prowler_scan_imports
         WHERE workspace_id = $1
         ORDER BY observed_at DESC, id DESC
         LIMIT 1",
    )
    .bind(&member.workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let scope_assessments = load_control_live_scope_assessments(
        &mut *connection,
        &member.workspace_id,
        &catalog_rule_ids,
        latest_scan_id,
    )
    .await?;

    let mut not_assessed_checks = Vec::new();
    let mut not_assessed_check_regions = Vec::new();
    let mut not_assessed_services = Vec::new();
    for item in &scope_assessments {
        if item.assessment_state != AssessmentState::NotAssessed {
            continue;
        }
        match item.item_kind {
            ScopeItemKind::Check => not_assessed_checks.push(item.item_key.clone()),
            ScopeItemKind::CheckRegion => not_assessed_check_regions.push(item.item_key.clone()),
            ScopeItemKind::Service => not_assessed_services.push(item.item_key.clone()),
            ScopeItemKind::Region => {}
        }
    }

    let counts = sqlx::query_as::<_, ControlSummaryRow>(sqlx::AssertSqlSafe(format!(
        "WITH ranked AS (
             SELECT f.*,
                    FIRST_VALUE(f.scan_id) OVER (
                        PARTITION BY f.workspace_id, f.prowler_check_id, f.region, f.resource_id
                        ORDER BY f.observed_at DESC, f.scan_id DESC, f.id DESC
                    ) AS latest_scan_id
             FROM prowler_scan_findings f
             WHERE f.workspace_id = $1
         ),
         current_findings AS (
             SELECT f.reported_verdict,
                    {ACTIVE_EXCEPTION_SQL} AS exception_active
             FROM ranked f
             WHERE f.catalog_rule_id = ANY($2)
               AND f.scan_id = f.latest_scan_id
               AND NOT (
                   $3::bigint IS NOT NULL
                   AND f.scan_id <> $3
                   AND (
                       f.prowler_check_id = ANY($4)
                       OR (f.prowler_check_id || '@' || f.region) = ANY($5)
                       OR f.service = ANY($6)
                   )
               )
         )
         SELECT count(*) FILTER (WHERE reported_verdict = 'pass') AS passing_count,
                count(*) FILTER (WHERE reported_verdict = 'fail' AND NOT exception_active)
                    AS failing_count,
                count(*) FILTER (WHERE reported_verdict = 'fail' AND exception_active)
                    AS excepted_count,
                count(*) FILTER (WHERE reported_verdict = 'insufficient_evidence')
                    AS insufficient_evidence_count
         FROM current_findings"
    )))
    .bind(&member.workspace_id)
    .bind(&catalog_rule_ids)
    .bind(latest_scan_id)
    .bind(&not_assessed_checks)
    .bind(&not_assessed_check_regions)
    .bind(&not_assessed_services)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let not_assessed_count = i64::try_from(
        scope_assessments
            .iter()
            .filter(|item| item.assessment_state == AssessmentState::NotAssessed)
            .count(),
    )
    .unwrap_or(i64::MAX);

    let scope_blocks_pass = scope_assessments.iter().any(|item| {
        item.assessment_state == AssessmentState::NotAssessed
            || matches!(
                item.effective_verdict,
                Some(EffectiveVerdict::Failed | EffectiveVerdict::InsufficientEvidence)
            )
    });

    let has_passing_evidence = counts.passing_count > 0
        && counts.failing_count == 0
        && counts.insufficient_evidence_count == 0
        && not_assessed_count == 0
        && !scope_blocks_pass;

    let mut rows = sqlx::query_as::<_, FindingRow>(sqlx::AssertSqlSafe(format!(
        "WITH ranked AS (
             SELECT f.*,
                    FIRST_VALUE(f.scan_id) OVER (
                        PARTITION BY f.workspace_id, f.prowler_check_id, f.region, f.resource_id
                        ORDER BY f.observed_at DESC, f.scan_id DESC, f.id DESC
                    ) AS latest_scan_id
             FROM prowler_scan_findings f
             WHERE f.workspace_id = $1
         ),
         effective AS (
             SELECT f.*,
                    (
                        $4::bigint IS NOT NULL
                        AND f.scan_id <> $4
                        AND (
                            f.prowler_check_id = ANY($5)
                            OR (f.prowler_check_id || '@' || f.region) = ANY($6)
                            OR f.service = ANY($7)
                        )
                    ) AS superseded_by_scope
             FROM ranked f
         )
         SELECT f.id::text AS id,
                f.scan_id::text AS scan_id,
                f.finding_index,
                f.finding_uid,
                f.prowler_check_id,
                f.catalog_rule_id,
                f.catalog_rule_version,
                f.region,
                f.service,
                f.resource_id,
                f.resource_type,
                f.check_title,
                f.observed_at,
                f.raw_status_code,
                f.scanner_suppressed,
                f.suppression_note,
                f.reported_verdict,
                {ACTIVE_EXCEPTION_SQL} AS exception_active,
                (f.scan_id <> f.latest_scan_id OR f.superseded_by_scope) AS superseded,
                CASE
                    WHEN f.superseded_by_scope THEN ($4::bigint)::text
                    WHEN f.scan_id <> f.latest_scan_id THEN f.latest_scan_id::text
                END AS superseded_by_scan_id,
                f.check_id
         FROM effective f
         WHERE f.catalog_rule_id = ANY($2)
           AND ($3::boolean OR (f.scan_id = f.latest_scan_id AND NOT f.superseded_by_scope))
           AND ($8::timestamptz IS NULL OR (f.observed_at, f.scan_id, f.id) < ($8, $9, $10))
         ORDER BY f.observed_at DESC, f.scan_id DESC, f.id DESC
         LIMIT $11"
    )))
    .bind(&member.workspace_id)
    .bind(&catalog_rule_ids)
    .bind(query.include_superseded)
    .bind(latest_scan_id)
    .bind(&not_assessed_checks)
    .bind(&not_assessed_check_regions)
    .bind(&not_assessed_services)
    .bind(cursor.map(|(observed_at, _, _)| observed_at))
    .bind(cursor.map(|(_, scan_id, _)| scan_id))
    .bind(cursor.map(|(_, _, id)| id))
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_after = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.clone())
    } else {
        None
    };

    Ok(ControlFindingsData {
        catalog_rule_ids,
        summary: ProwlerControlFindingsSummary {
            passing_count: counts.passing_count,
            failing_count: counts.failing_count,
            excepted_count: counts.excepted_count,
            insufficient_evidence_count: counts.insufficient_evidence_count,
            not_assessed_count,
            has_passing_evidence,
        },
        scope_assessments,
        findings: rows.into_iter().map(ProwlerFindingView::from).collect(),
        next_after,
    })
}

const fn scope_kind_rank(kind: ScopeItemKind) -> u8 {
    match kind {
        ScopeItemKind::Check => 0,
        ScopeItemKind::Region => 1,
        ScopeItemKind::Service => 2,
        ScopeItemKind::CheckRegion => 3,
    }
}

fn not_assessed_view(
    item_kind: ScopeItemKind,
    item_key: String,
    catalog_rule_id: Option<String>,
) -> ProwlerScopeAssessmentView {
    ProwlerScopeAssessmentView {
        item_kind,
        item_key,
        catalog_rule_id,
        assessment_state: AssessmentState::NotAssessed,
        verdict: None,
        effective_verdict: None,
        finding_count: 0,
        passed_count: 0,
        failed_count: 0,
        muted_count: 0,
        excepted_count: 0,
        insufficient_evidence_count: 0,
    }
}

#[derive(FromRow)]
struct LiveCheckRegionCountsRow {
    prowler_check_id: String,
    region: String,
    finding_count: i32,
    passed_count: i32,
    failed_count: i32,
    muted_count: i32,
    insufficient_evidence_count: i32,
    excepted_count: i32,
}

#[derive(Clone, Copy, Debug, Default)]
struct LiveScopeCounts {
    finding_count: i32,
    passed_count: i32,
    failed_count: i32,
    muted_count: i32,
    insufficient_evidence_count: i32,
    excepted_count: i32,
}

impl LiveScopeCounts {
    fn add_row(&mut self, row: &LiveCheckRegionCountsRow) {
        self.finding_count = self.finding_count.saturating_add(row.finding_count);
        self.passed_count = self.passed_count.saturating_add(row.passed_count);
        self.failed_count = self.failed_count.saturating_add(row.failed_count);
        self.muted_count = self.muted_count.saturating_add(row.muted_count);
        self.insufficient_evidence_count = self
            .insufficient_evidence_count
            .saturating_add(row.insufficient_evidence_count);
        self.excepted_count = self.excepted_count.saturating_add(row.excepted_count);
    }

    fn into_view(
        self,
        item_kind: ScopeItemKind,
        item_key: String,
        catalog_rule_id: Option<String>,
    ) -> ProwlerScopeAssessmentView {
        if self.finding_count == 0 {
            return not_assessed_view(item_kind, item_key, catalog_rule_id);
        }
        let verdict = if self.failed_count > 0 {
            ScopeVerdict::Failed
        } else if self.insufficient_evidence_count > 0 {
            ScopeVerdict::InsufficientEvidence
        } else {
            ScopeVerdict::Passed
        };
        let unexcepted_failed = self.failed_count.saturating_sub(self.excepted_count);
        let effective_verdict = if unexcepted_failed > 0 {
            EffectiveVerdict::Failed
        } else if self.insufficient_evidence_count > 0 {
            EffectiveVerdict::InsufficientEvidence
        } else if self.excepted_count > 0 {
            EffectiveVerdict::Excepted
        } else {
            EffectiveVerdict::Passed
        };
        ProwlerScopeAssessmentView {
            item_kind,
            item_key,
            catalog_rule_id,
            assessment_state: AssessmentState::Assessed,
            verdict: Some(verdict),
            effective_verdict: Some(effective_verdict),
            finding_count: self.finding_count,
            passed_count: self.passed_count,
            failed_count: self.failed_count,
            muted_count: self.muted_count,
            excepted_count: self.excepted_count,
            insufficient_evidence_count: self.insufficient_evidence_count,
        }
    }
}

/// Evaluates a control's live expected-scope assessments by merging current
/// `prowler_import_settings` against the latest scan's actual findings and stored assessments.
async fn load_control_live_scope_assessments(
    connection: &mut PgConnection,
    workspace_id: &str,
    catalog_rule_ids: &[String],
    latest_scan_id: Option<i64>,
) -> Result<Vec<ProwlerScopeAssessmentView>, AppError> {
    let mut mapped_checks: BTreeMap<&'static str, &'static catalog::ProwlerCatalogEntry> =
        BTreeMap::new();
    for rule_id in catalog_rule_ids {
        for entry in catalog::checks_for_catalog_rule(rule_id) {
            mapped_checks.insert(entry.prowler_check_id, entry);
        }
    }
    let mapped_services: BTreeSet<&'static str> =
        mapped_checks.values().map(|entry| entry.service).collect();

    let (expected_checks, expected_regions, expected_services) =
        sqlx::query_as::<_, (Vec<String>, Vec<String>, Vec<String>)>(
            "SELECT expected_checks, expected_regions, expected_services
             FROM prowler_import_settings
             WHERE workspace_id = $1",
        )
        .bind(workspace_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
        .unwrap_or_default();

    let mut items: BTreeMap<(u8, String), ProwlerScopeAssessmentView> = BTreeMap::new();

    let Some(scan_id) = latest_scan_id else {
        for check_id in &expected_checks {
            if let Some(entry) = mapped_checks.get(check_id.as_str()) {
                items
                    .entry((scope_kind_rank(ScopeItemKind::Check), check_id.clone()))
                    .or_insert_with(|| {
                        not_assessed_view(
                            ScopeItemKind::Check,
                            check_id.clone(),
                            entry.catalog_rule_id.map(str::to_owned),
                        )
                    });
            }
        }
        if !expected_regions.is_empty() {
            for entry in mapped_checks.values() {
                if entry.scope_kind != ProwlerCheckScope::Regional {
                    continue;
                }
                for region in &expected_regions {
                    let key = format!("{}@{region}", entry.prowler_check_id);
                    items
                        .entry((scope_kind_rank(ScopeItemKind::CheckRegion), key.clone()))
                        .or_insert_with(|| {
                            not_assessed_view(
                                ScopeItemKind::CheckRegion,
                                key,
                                entry.catalog_rule_id.map(str::to_owned),
                            )
                        });
                }
            }
        }
        for service in &expected_services {
            if mapped_services.contains(service.as_str()) {
                items
                    .entry((scope_kind_rank(ScopeItemKind::Service), service.clone()))
                    .or_insert_with(|| {
                        not_assessed_view(ScopeItemKind::Service, service.clone(), None)
                    });
            }
        }
        return Ok(items.into_values().collect());
    };

    let stored = load_scan_scope_assessments(
        &mut *connection,
        workspace_id,
        scan_id,
        Some(catalog_rule_ids),
    )
    .await?;
    for row in stored {
        items.insert((scope_kind_rank(row.item_kind), row.item_key.clone()), row);
    }

    let finding_counts =
        sqlx::query_as::<_, LiveCheckRegionCountsRow>(sqlx::AssertSqlSafe(format!(
            "WITH scan_findings AS (
             SELECT f.prowler_check_id,
                    f.region,
                    f.reported_verdict,
                    f.scanner_suppressed,
                    {ACTIVE_EXCEPTION_SQL} AS exception_active
             FROM prowler_scan_findings f
             WHERE f.workspace_id = $1
               AND f.scan_id = $2
               AND f.catalog_rule_id = ANY($3)
         )
         SELECT prowler_check_id,
                region,
                count(*)::integer AS finding_count,
                count(*) FILTER (WHERE reported_verdict = 'pass')::integer AS passed_count,
                count(*) FILTER (WHERE reported_verdict = 'fail')::integer AS failed_count,
                count(*) FILTER (WHERE scanner_suppressed)::integer AS muted_count,
                count(*) FILTER (WHERE reported_verdict = 'insufficient_evidence')::integer
                    AS insufficient_evidence_count,
                count(*) FILTER (WHERE exception_active)::integer AS excepted_count
         FROM scan_findings
         GROUP BY prowler_check_id, region"
        )))
        .bind(workspace_id)
        .bind(scan_id)
        .bind(catalog_rule_ids)
        .fetch_all(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;

    let mut by_check_region: HashMap<(&str, &str), LiveScopeCounts> = HashMap::new();
    let mut by_check: HashMap<&str, LiveScopeCounts> = HashMap::new();
    for row in &finding_counts {
        by_check_region
            .entry((row.prowler_check_id.as_str(), row.region.as_str()))
            .or_default()
            .add_row(row);
        by_check
            .entry(row.prowler_check_id.as_str())
            .or_default()
            .add_row(row);
    }

    for check_id in &expected_checks {
        let Some(entry) = mapped_checks.get(check_id.as_str()) else {
            continue;
        };
        let check_counts = by_check.get(check_id.as_str()).copied().unwrap_or_default();
        items
            .entry((scope_kind_rank(ScopeItemKind::Check), check_id.clone()))
            .or_insert_with(|| {
                check_counts.into_view(
                    ScopeItemKind::Check,
                    check_id.clone(),
                    entry.catalog_rule_id.map(str::to_owned),
                )
            });
        if entry.scope_kind == ProwlerCheckScope::Regional && !expected_regions.is_empty() {
            for region in &expected_regions {
                let key = format!("{check_id}@{region}");
                let pair_counts = by_check_region
                    .get(&(check_id.as_str(), region.as_str()))
                    .copied()
                    .unwrap_or_default();
                items
                    .entry((scope_kind_rank(ScopeItemKind::CheckRegion), key.clone()))
                    .or_insert_with(|| {
                        pair_counts.into_view(
                            ScopeItemKind::CheckRegion,
                            key,
                            entry.catalog_rule_id.map(str::to_owned),
                        )
                    });
            }
        }
    }

    if !expected_regions.is_empty() {
        for entry in mapped_checks.values() {
            if entry.scope_kind != ProwlerCheckScope::Regional {
                continue;
            }
            for region in &expected_regions {
                let pair_counts = by_check_region
                    .get(&(entry.prowler_check_id, region.as_str()))
                    .copied()
                    .unwrap_or_default();
                if pair_counts.finding_count == 0 {
                    let key = format!("{}@{region}", entry.prowler_check_id);
                    items
                        .entry((scope_kind_rank(ScopeItemKind::CheckRegion), key.clone()))
                        .or_insert_with(|| {
                            not_assessed_view(
                                ScopeItemKind::CheckRegion,
                                key,
                                entry.catalog_rule_id.map(str::to_owned),
                            )
                        });
                }
            }
        }
    }

    let relevant_services: Vec<&str> = expected_services
        .iter()
        .map(String::as_str)
        .filter(|service| mapped_services.contains(service))
        .collect();
    if !relevant_services.is_empty() {
        let assessed_services: BTreeSet<String> = sqlx::query_scalar::<_, String>(
            "SELECT DISTINCT service
             FROM prowler_scan_findings
             WHERE workspace_id = $1
               AND scan_id = $2
               AND service = ANY($3)",
        )
        .bind(workspace_id)
        .bind(scan_id)
        .bind(&relevant_services)
        .fetch_all(connection)
        .await
        .map_err(errors::database_unavailable)?
        .into_iter()
        .collect();
        for service in relevant_services {
            if !assessed_services.contains(service) {
                items
                    .entry((scope_kind_rank(ScopeItemKind::Service), service.to_owned()))
                    .or_insert_with(|| {
                        not_assessed_view(ScopeItemKind::Service, service.to_owned(), None)
                    });
            }
        }
    }

    let checks_missing_region: BTreeSet<String> = items
        .values()
        .filter(|item| {
            item.item_kind == ScopeItemKind::CheckRegion
                && item.assessment_state == AssessmentState::NotAssessed
        })
        .filter_map(|item| {
            item.item_key
                .split_once('@')
                .map(|(check_id, _)| check_id.to_owned())
        })
        .collect();
    for item in items.values_mut() {
        if item.item_kind == ScopeItemKind::Check
            && item.assessment_state == AssessmentState::Assessed
            && checks_missing_region.contains(&item.item_key)
        {
            if item.verdict == Some(ScopeVerdict::Passed) {
                item.verdict = Some(ScopeVerdict::InsufficientEvidence);
            }
            if matches!(
                item.effective_verdict,
                Some(EffectiveVerdict::Passed | EffectiveVerdict::Excepted)
            ) {
                item.effective_verdict = Some(EffectiveVerdict::InsufficientEvidence);
            }
        }
    }

    Ok(items.into_values().collect())
}

#[derive(Serialize)]
struct SuggestionInsertRow<'a> {
    prowler_check_ids: &'a [String],
    framework: &'static str,
    source_framework_key: &'a str,
    source_requirement_code: &'a str,
    suggested_pack_framework: &'static str,
    suggested_pack_edition: &'static str,
    suggested_requirement_identifier: &'a str,
}

#[derive(FromRow)]
struct SuggestionRow {
    id: i64,
    scan_id: i64,
    prowler_check_ids: Vec<String>,
    framework: String,
    source_framework_key: String,
    source_requirement_code: String,
    suggested_pack_framework: String,
    suggested_pack_edition: String,
    suggested_requirement_identifier: String,
    status: SuggestionStatus,
    confirmed_control_id: Option<i64>,
    confirmed_control_revision: Option<i32>,
    confirmed_requirement_id: Option<i64>,
    decided_by_member_id: Option<String>,
    decided_at: Option<DateTime<Utc>>,
    decision_request_id: Option<String>,
}

impl SuggestionRow {
    fn into_view(self) -> Result<ProwlerFrameworkSuggestionView, AppError> {
        let framework = FrameworkTagKind::parse(&self.framework)
            .ok_or_else(|| AppError::internal(ErrorCode::ProwlerSuggestionInvalid))?;
        Ok(ProwlerFrameworkSuggestionView {
            id: self.id.to_string(),
            scan_id: self.scan_id.to_string(),
            prowler_check_ids: self.prowler_check_ids,
            framework,
            source_framework_key: self.source_framework_key,
            source_requirement_code: self.source_requirement_code,
            suggested_pack_framework: self.suggested_pack_framework,
            suggested_pack_edition: self.suggested_pack_edition,
            suggested_requirement_identifier: self.suggested_requirement_identifier,
            status: self.status,
            confirmed_control_id: self.confirmed_control_id.map(|id| id.to_string()),
            confirmed_control_revision: self.confirmed_control_revision,
            confirmed_requirement_id: self.confirmed_requirement_id.map(|id| id.to_string()),
            decided_by_member_id: self.decided_by_member_id,
            decided_at: self.decided_at,
        })
    }
}

pub async fn list_framework_suggestions(
    connection: &mut PgConnection,
    workspace_id: &str,
    scan_id: i64,
    query: ListSuggestionsQuery,
) -> Result<(Vec<ProwlerFrameworkSuggestionView>, Option<String>), AppError> {
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM prowler_scan_imports WHERE workspace_id = $1 AND id = $2)",
    )
    .bind(workspace_id)
    .bind(scan_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    if !exists {
        return Err(not_found());
    }

    let after_id = match query.after.as_deref() {
        None => None,
        Some(raw) => {
            let cursor_id = positive_id(raw)?;
            let found = sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (
                     SELECT 1 FROM prowler_framework_tag_suggestions
                     WHERE workspace_id = $1 AND scan_id = $2 AND id = $3
                 )",
            )
            .bind(workspace_id)
            .bind(scan_id)
            .bind(cursor_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            if !found {
                return Err(invalid());
            }
            Some(cursor_id)
        }
    };

    let mut rows = sqlx::query_as::<_, SuggestionRow>(
        "SELECT id, scan_id, prowler_check_ids, framework, source_framework_key,
                source_requirement_code, suggested_pack_framework, suggested_pack_edition,
                suggested_requirement_identifier, status, confirmed_control_id,
                confirmed_control_revision, confirmed_requirement_id, decided_by_member_id,
                decided_at, decision_request_id
         FROM prowler_framework_tag_suggestions
         WHERE workspace_id = $1 AND scan_id = $2
           AND ($3::text IS NULL OR framework = $3)
           AND ($4::text IS NULL OR status = $4)
           AND ($5::bigint IS NULL OR id > $5)
         ORDER BY id ASC
         LIMIT $6",
    )
    .bind(workspace_id)
    .bind(scan_id)
    .bind(query.framework.map(FrameworkTagKind::as_str))
    .bind(query.status)
    .bind(after_id)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let next_after = if rows.len() > PAGE_SIZE {
        rows.truncate(PAGE_SIZE);
        rows.last().map(|row| row.id.to_string())
    } else {
        None
    };

    let views = rows
        .into_iter()
        .map(SuggestionRow::into_view)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((views, next_after))
}

#[derive(FromRow)]
struct ActivePackRow {
    superseded: bool,
    id: i64,
    legacy_framework: Option<String>,
    active: bool,
}

#[derive(FromRow)]
struct ConfirmedRequirementRow {
    origin: Origin,
    framework: String,
    edition: String,
    identifier: String,
}

struct ConfirmTarget {
    control_id: i64,
    expected_revision: i32,
    pack_origin: Origin,
    pack_framework: String,
    pack_edition: String,
    requirement_identifier: String,
}

pub async fn decide_framework_suggestion(
    connection: &mut PgConnection,
    member: &Member,
    scan_id: i64,
    suggestion_id: i64,
    input: DecideProwlerFrameworkSuggestionRequest,
) -> Result<ProwlerFrameworkSuggestionView, AppError> {
    if input.workspace_id != member.workspace_id {
        return Err(not_found());
    }
    if input.member_id != member.member_id {
        return Err(forbidden(ErrorCode::SessionBindingMismatch));
    }
    if !valid_id(&input.request_id) {
        return Err(invalid());
    }

    let suggestion = sqlx::query_as::<_, SuggestionRow>(
        "SELECT id, scan_id, prowler_check_ids, framework, source_framework_key,
                source_requirement_code, suggested_pack_framework, suggested_pack_edition,
                suggested_requirement_identifier, status, confirmed_control_id,
                confirmed_control_revision, confirmed_requirement_id, decided_by_member_id,
                decided_at, decision_request_id
         FROM prowler_framework_tag_suggestions
         WHERE workspace_id = $1 AND scan_id = $2 AND id = $3
         FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(scan_id)
    .bind(suggestion_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let confirm_target = match input.decision {
        SuggestionDecisionAction::Dismiss => {
            if input.control_id.is_some()
                || input.expected_revision.is_some()
                || input.pack_origin.is_some()
                || input.pack_framework.is_some()
                || input.pack_edition.is_some()
                || input.requirement_identifier.is_some()
            {
                return Err(invalid());
            }
            None
        }
        SuggestionDecisionAction::Confirm => {
            let control_id = positive_id(input.control_id.as_deref().ok_or_else(invalid)?)?;
            let expected_revision = input
                .expected_revision
                .filter(|rev| *rev >= 1)
                .ok_or_else(invalid)?;
            let pack_origin = input.pack_origin.unwrap_or(Origin::Shipped);
            let pack_framework = non_empty_override(
                input.pack_framework.as_deref(),
                &suggestion.suggested_pack_framework,
            )?;
            let pack_edition = non_empty_override(
                input.pack_edition.as_deref(),
                &suggestion.suggested_pack_edition,
            )?;
            let requirement_identifier = non_empty_override(
                input.requirement_identifier.as_deref(),
                &suggestion.suggested_requirement_identifier,
            )?;
            Some(ConfirmTarget {
                control_id,
                expected_revision,
                pack_origin,
                pack_framework: pack_framework.to_owned(),
                pack_edition: pack_edition.to_owned(),
                requirement_identifier: requirement_identifier.to_owned(),
            })
        }
    };

    if suggestion.status != SuggestionStatus::Pending {
        let same_actor_and_request = suggestion.decided_by_member_id.as_deref()
            == Some(member.member_id.as_str())
            && suggestion.decision_request_id.as_deref() == Some(input.request_id.as_str());
        if same_actor_and_request {
            match (&confirm_target, suggestion.status) {
                (None, SuggestionStatus::Dismissed) => {
                    return suggestion.into_view();
                }
                (Some(target), SuggestionStatus::Confirmed)
                    if suggestion.confirmed_control_id == Some(target.control_id)
                        && suggestion.confirmed_control_revision
                            == Some(target.expected_revision) =>
                {
                    if let Some(requirement_id) = suggestion.confirmed_requirement_id {
                        let stored = sqlx::query_as::<_, ConfirmedRequirementRow>(
                            "SELECT p.origin, p.framework, p.edition, r.identifier
                             FROM framework_pack_requirements r
                             JOIN framework_packs p
                               ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
                             WHERE r.workspace_id = $1 AND r.id = $2",
                        )
                        .bind(&member.workspace_id)
                        .bind(requirement_id)
                        .fetch_optional(&mut *connection)
                        .await
                        .map_err(errors::database_unavailable)?;
                        if let Some(stored) = stored
                            && stored.origin == target.pack_origin
                            && stored.framework == target.pack_framework
                            && stored.edition == target.pack_edition
                            && stored.identifier == target.requirement_identifier
                        {
                            return suggestion.into_view();
                        }
                    }
                }
                _ => {}
            }
        }
        return Err(conflict(ErrorCode::SuggestionAlreadyDecided));
    }

    let updated = match confirm_target {
        None => sqlx::query_as::<_, SuggestionRow>(
            "UPDATE prowler_framework_tag_suggestions
             SET status = 'dismissed',
                 decided_by_member_id = $4,
                 decided_at = statement_timestamp(),
                 decision_request_id = $5
             WHERE workspace_id = $1 AND scan_id = $2 AND id = $3
             RETURNING id, scan_id, prowler_check_ids, framework, source_framework_key,
                       source_requirement_code, suggested_pack_framework, suggested_pack_edition,
                       suggested_requirement_identifier, status, confirmed_control_id,
                       confirmed_control_revision, confirmed_requirement_id,
                       decided_by_member_id, decided_at, decision_request_id",
        )
        .bind(&member.workspace_id)
        .bind(scan_id)
        .bind(suggestion_id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_input)?,
        Some(target) => {
            // Lock `framework_packs` before `program_controls` to match
            // `framework_packs::gaps::map` and avoid AB/BA deadlocks (`40P01`).
            let pack = sqlx::query_as::<_, ActivePackRow>(
                "SELECT p.id, p.superseded, p.legacy_framework::text, COALESCE(latest.active, false) AS active
                 FROM framework_packs p
                 LEFT JOIN LATERAL (
                     SELECT a.active FROM framework_pack_activations a
                     WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                     ORDER BY a.id DESC LIMIT 1
                 ) latest ON TRUE
                 WHERE p.workspace_id = $1 AND p.origin = $2
                   AND p.framework = $3 AND p.edition = $4
                 FOR SHARE OF p",
            )
            .bind(&member.workspace_id)
            .bind(target.pack_origin)
            .bind(&target.pack_framework)
            .bind(&target.pack_edition)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            let Some(pack) = pack.filter(|row| row.active) else {
                return Err(conflict(ErrorCode::FrameworkPackNotActive));
            };
            if pack.superseded {
                return Err(conflict(ErrorCode::PackSuperseded));
            }

            let requirement = sqlx::query_as::<_, (i64, bool)>(sqlx::AssertSqlSafe(format!(
                "SELECT r.id, {REQUIREMENT_IS_SECTION}
                 FROM framework_pack_requirements r
                 WHERE r.workspace_id = $1 AND r.pack_id = $2 AND r.identifier = $3"
            )))
            .bind(&member.workspace_id)
            .bind(pack.id)
            .bind(&target.requirement_identifier)
            .fetch_optional(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
            let Some((requirement_id, false)) = requirement else {
                return Err(unprocessable(ErrorCode::SuggestionRequirementUnmappable));
            };

            require_control(&mut *connection, member, target.control_id, true).await?;
            require_not_retired(&mut *connection, member, target.control_id).await?;
            let current_rev = current_revision(&mut *connection, member, target.control_id).await?;
            if current_rev != target.expected_revision {
                return Err(conflict(ErrorCode::RevisionChanged));
            }

            let mapping_request_id = format!("prowler-suggestion:{scan_id}:{suggestion_id}");
            sqlx::query(
                "INSERT INTO framework_requirement_mappings
                     (workspace_id, requirement_id, control_id, control_revision,
                      mapped_by_member_id, request_id)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (workspace_id, requirement_id, control_id)
                 DO UPDATE SET unmapped_at = NULL, unmapped_by_member_id = NULL
                 WHERE framework_requirement_mappings.unmapped_at IS NOT NULL",
            )
            .bind(&member.workspace_id)
            .bind(requirement_id)
            .bind(target.control_id)
            .bind(target.expected_revision)
            .bind(&member.member_id)
            .bind(&mapping_request_id)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;

            if pack.legacy_framework.is_some() {
                sqlx::query(
                    "INSERT INTO control_framework_references
                         (workspace_id, control_id, control_revision, framework, edition,
                          reference_code, mapped_by_member_id)
                     SELECT $1, $2, $3, p.legacy_framework, p.edition, upper($5), $6
                     FROM framework_packs p
                     WHERE p.workspace_id = $1 AND p.id = $4
                       AND p.legacy_framework IS NOT NULL
                       AND upper($5) ~ '^[A-Z0-9]+([._-][A-Z0-9]+)*$'
                     ON CONFLICT DO NOTHING",
                )
                .bind(&member.workspace_id)
                .bind(target.control_id)
                .bind(target.expected_revision)
                .bind(pack.id)
                .bind(&target.requirement_identifier)
                .bind(&member.member_id)
                .execute(&mut *connection)
                .await
                .map_err(errors::database_input)?;
            }

            sqlx::query_as::<_, SuggestionRow>(
                "UPDATE prowler_framework_tag_suggestions
                 SET status = 'confirmed',
                     confirmed_control_id = $4,
                     confirmed_control_revision = $5,
                     confirmed_requirement_id = $6,
                     decided_by_member_id = $7,
                     decided_at = statement_timestamp(),
                     decision_request_id = $8
                 WHERE workspace_id = $1 AND scan_id = $2 AND id = $3
                 RETURNING id, scan_id, prowler_check_ids, framework, source_framework_key,
                           source_requirement_code, suggested_pack_framework,
                           suggested_pack_edition, suggested_requirement_identifier, status,
                           confirmed_control_id, confirmed_control_revision,
                           confirmed_requirement_id, decided_by_member_id, decided_at,
                           decision_request_id",
            )
            .bind(&member.workspace_id)
            .bind(scan_id)
            .bind(suggestion_id)
            .bind(target.control_id)
            .bind(target.expected_revision)
            .bind(requirement_id)
            .bind(&member.member_id)
            .bind(&input.request_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_input)?
        }
    };

    access::event(
        connection,
        &member.workspace_id,
        &member.member_id,
        "prowler_framework_suggestion_decided",
        None,
    )
    .await
    .map_err(errors::database_unavailable)?;

    updated.into_view()
}

fn non_empty_override<'a>(
    provided: Option<&'a str>,
    default: &'a str,
) -> Result<&'a str, AppError> {
    match provided {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Err(invalid())
            } else {
                Ok(trimmed)
            }
        }
        None => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;

    use super::*;

    fn sample_finding(
        index: usize,
        check_id: &str,
        region: &str,
        service: &str,
        verdict: ReportedVerdict,
        suppressed: bool,
    ) -> ParsedFinding {
        let entry = catalog::find_check(check_id);
        ParsedFinding {
            finding_index: index,
            finding_uid: format!("uid-{index}"),
            prowler_check_id: check_id.to_owned(),
            catalog_rule_id: entry.and_then(|item| item.catalog_rule_id),
            catalog_rule_version: entry.and_then(|item| item.catalog_rule_version),
            region: region.to_owned(),
            service: service.to_owned(),
            resource_id: format!("arn:aws:{service}:{region}:111122223333:res/{index}"),
            resource_type: None,
            check_title: format!("Title for {check_id}"),
            observed_at: DateTime::from_timestamp(1_767_225_600, 0).unwrap(),
            raw_status_code: match verdict {
                ReportedVerdict::Pass => "PASS".to_owned(),
                ReportedVerdict::Fail => "FAIL".to_owned(),
                ReportedVerdict::InsufficientEvidence => "MANUAL".to_owned(),
            },
            scanner_suppressed: suppressed,
            suppression_note: suppressed.then(|| "Muted in scan".to_owned()),
            reported_verdict: verdict,
        }
    }

    #[test]
    fn regional_check_missing_expected_region_never_passes() {
        let checks = vec![
            "guardduty_is_enabled".to_owned(),
            "iam_root_mfa_enabled".to_owned(),
            "rds_instance_storage_encrypted".to_owned(),
        ];
        let regions = vec!["eu-west-1".to_owned(), "us-east-1".to_owned()];
        let services = vec!["guardduty".to_owned(), "rds".to_owned()];
        let findings = vec![
            sample_finding(
                0,
                "guardduty_is_enabled",
                "us-east-1",
                "guardduty",
                ReportedVerdict::Pass,
                false,
            ),
            sample_finding(
                1,
                "iam_root_mfa_enabled",
                "us-east-1",
                "iam",
                ReportedVerdict::Pass,
                false,
            ),
        ];

        let assessments =
            compute_scope_assessments(&checks, &regions, &services, &findings).unwrap();

        let guardduty_parent = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::Check && item.item_key == "guardduty_is_enabled"
            })
            .unwrap();
        assert_eq!(guardduty_parent.assessment_state, AssessmentState::Assessed);
        assert_eq!(
            guardduty_parent.verdict,
            Some(ScopeVerdict::InsufficientEvidence)
        );

        let guardduty_eu = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::CheckRegion
                    && item.item_key == "guardduty_is_enabled@eu-west-1"
            })
            .unwrap();
        assert_eq!(guardduty_eu.assessment_state, AssessmentState::NotAssessed);
        assert_eq!(guardduty_eu.verdict, None);
        assert_eq!(guardduty_eu.finding_count, 0);

        // Global check passes without requiring per-region pairs.
        let root_mfa = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::Check && item.item_key == "iam_root_mfa_enabled"
            })
            .unwrap();
        assert_eq!(root_mfa.assessment_state, AssessmentState::Assessed);
        assert_eq!(root_mfa.verdict, Some(ScopeVerdict::Passed));
        assert!(assessments.iter().all(|item| {
            !(item.item_kind == ScopeItemKind::CheckRegion
                && item.item_key.starts_with("iam_root_mfa_enabled@"))
        }));

        // Missing check, region, and service are all recorded as not_assessed.
        let rds_check = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::Check
                    && item.item_key == "rds_instance_storage_encrypted"
            })
            .unwrap();
        assert_eq!(rds_check.assessment_state, AssessmentState::NotAssessed);
        assert_eq!(rds_check.verdict, None);

        let eu_region = assessments
            .iter()
            .find(|item| item.item_kind == ScopeItemKind::Region && item.item_key == "eu-west-1")
            .unwrap();
        assert_eq!(eu_region.assessment_state, AssessmentState::NotAssessed);

        let rds_service = assessments
            .iter()
            .find(|item| item.item_kind == ScopeItemKind::Service && item.item_key == "rds")
            .unwrap();
        assert_eq!(rds_service.assessment_state, AssessmentState::NotAssessed);
    }

    #[test]
    fn muted_finding_counts_as_failed_in_scope_verdict() {
        let checks = vec!["guardduty_is_enabled".to_owned()];
        let regions = vec!["us-east-1".to_owned()];
        let services = vec!["guardduty".to_owned()];
        let findings = vec![sample_finding(
            0,
            "guardduty_is_enabled",
            "us-east-1",
            "guardduty",
            ReportedVerdict::Fail,
            true,
        )];

        let assessments =
            compute_scope_assessments(&checks, &regions, &services, &findings).unwrap();
        let parent = assessments
            .iter()
            .find(|item| item.item_kind == ScopeItemKind::Check)
            .unwrap();
        assert_eq!(parent.assessment_state, AssessmentState::Assessed);
        assert_eq!(parent.verdict, Some(ScopeVerdict::Failed));
        assert_eq!(parent.failed_count, 1);
        assert_eq!(parent.muted_count, 1);
    }

    #[test]
    fn muted_pass_and_manual_keep_underlying_verdicts_in_scope_assessments() {
        let checks = vec![
            "guardduty_is_enabled".to_owned(),
            "rds_instance_storage_encrypted".to_owned(),
        ];
        let regions = vec!["us-east-1".to_owned()];
        let services = vec!["guardduty".to_owned(), "rds".to_owned()];
        let findings = vec![
            sample_finding(
                0,
                "guardduty_is_enabled",
                "us-east-1",
                "guardduty",
                ReportedVerdict::Pass,
                true,
            ),
            sample_finding(
                1,
                "rds_instance_storage_encrypted",
                "us-east-1",
                "rds",
                ReportedVerdict::InsufficientEvidence,
                true,
            ),
        ];

        let assessments =
            compute_scope_assessments(&checks, &regions, &services, &findings).unwrap();

        let gd = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::Check && item.item_key == "guardduty_is_enabled"
            })
            .unwrap();
        assert_eq!(gd.verdict, Some(ScopeVerdict::Passed));
        assert_eq!(gd.passed_count, 1);
        assert_eq!(gd.failed_count, 0);
        assert_eq!(gd.muted_count, 1);

        let rds = assessments
            .iter()
            .find(|item| {
                item.item_kind == ScopeItemKind::Check
                    && item.item_key == "rds_instance_storage_encrypted"
            })
            .unwrap();
        assert_eq!(rds.verdict, Some(ScopeVerdict::InsufficientEvidence));
        assert_eq!(rds.insufficient_evidence_count, 1);
        assert_eq!(rds.failed_count, 0);
        assert_eq!(rds.muted_count, 1);
    }
}
