//! What the workspace has recorded that a SOC 2 document can say, read for the document's window.
//! Nothing here judges: a list that comes back empty becomes a marked gap in the draft.

use chrono::{Days, NaiveDate};
use sqlx::PgConnection;

use super::{Details, DocumentKind, ReportType};
use crate::{
    AppError,
    connector_contract::{Provider, health::provider_display_name},
    control_register::{
        program_profile::{self, DataKind},
        responsibilities::{self, ResponsibilityKey},
    },
    errors,
    framework_packs::applicability::{self, NotApplicableRequirement},
};

/// Most rows of one record list a draft names; a longer list is cut and says how many are left.
pub(super) const LIST_MAX: usize = 200;
/// One more than a draft names, so a list that was cut is told apart from one that just fits.
const READ_MAX: i64 = LIST_MAX as i64 + 1;

/// The first and the last day a document speaks about, both included.
#[derive(Clone, Copy, Debug)]
pub(super) struct Window {
    pub(super) from: NaiveDate,
    pub(super) through: NaiveDate,
}

#[derive(sqlx::FromRow)]
pub(super) struct ScopeEntry {
    pub(super) name: String,
    pub(super) description: String,
}

#[derive(sqlx::FromRow)]
pub(super) struct ScopeChange {
    pub(super) name: String,
    /// True when the entry came into scope, false when it left.
    pub(super) entered: bool,
    pub(super) on_day: NaiveDate,
}

pub(super) struct Responsibility {
    pub(super) name: String,
    /// Held by someone who still belongs to the workspace.
    pub(super) held: bool,
}

#[derive(sqlx::FromRow)]
pub(super) struct Vendor {
    pub(super) name: String,
    pub(super) service: String,
    /// Not stated yet for a proposed vendor.
    pub(super) country: Option<String>,
    pub(super) in_use: bool,
}

#[derive(sqlx::FromRow)]
pub(super) struct Control {
    pub(super) code: Option<String>,
    pub(super) title: String,
}

#[derive(Default)]
pub(super) struct Records {
    pub(super) website: Option<String>,
    pub(super) entities: Vec<ScopeEntry>,
    /// Systems and environments in scope.
    pub(super) systems: Vec<ScopeEntry>,
    pub(super) scope_changes: Vec<ScopeChange>,
    pub(super) commitments: Vec<(String, String)>,
    pub(super) connected: Vec<&'static str>,
    pub(super) responsibilities: Vec<Responsibility>,
    pub(super) policies: Vec<String>,
    /// The window's last day once it has come: the policies are those in force on it. `None` while
    /// it is still ahead: they are those in force today.
    pub(super) policies_on: Option<NaiveDate>,
    pub(super) data_kinds: Vec<DataKind>,
    /// How many incidents, exercises left out. Their titles stay in the incident register, which an
    /// approver of the document does not read.
    pub(super) incidents: i64,
    pub(super) categories: Vec<String>,
    /// The criteria decided as not applicable, with the reason.
    pub(super) not_applicable: Vec<NotApplicableRequirement>,
    pub(super) controls: Vec<Control>,
    pub(super) vendors: Vec<Vendor>,
    pub(super) vendor_changes: i64,
    /// First and last day of the next recorded SOC 2 audit period.
    pub(super) next_period: Option<(NaiveDate, NaiveDate)>,
}

/// The days a document speaks about: the period or date of its report, and for a bridge letter the
/// days after the report's period up to the letter's last day. `None` while a date is missing.
pub(super) fn window(
    kind: DocumentKind,
    report_type: ReportType,
    details: &Details,
) -> Option<Window> {
    let (from, through) = match (kind, report_type) {
        (DocumentKind::BridgeLetter, _) => (
            details.period_through?.checked_add_days(Days::new(1))?,
            details.bridge_through?,
        ),
        (_, ReportType::Type1) => (details.as_of?, details.as_of?),
        (_, ReportType::Type2) => (details.period_from?, details.period_through?),
    };
    Some(Window { from, through })
}

/// The scope entries of `kinds` in scope from `from` to `through`. An audit that names its own scope
/// is the narrower record, so it wins.
async fn scope(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: Option<&str>,
    (from, through): (NaiveDate, NaiveDate),
    kinds: &[&str],
) -> Result<Vec<ScopeEntry>, AppError> {
    sqlx::query_as::<_, ScopeEntry>(
        "SELECT entry.name, entry.description
         FROM program_scope_current_entries entry
         WHERE entry.workspace_id = $1 AND entry.kind::text = ANY($6)
           AND program_scope_entry_in_scope($1, entry.id, $3, $4)
           AND (NOT EXISTS (SELECT 1 FROM audit_engagement_scope_entries chosen
                            WHERE chosen.workspace_id = $1 AND chosen.engagement_id = $2)
                OR EXISTS (SELECT 1 FROM audit_engagement_scope_entries chosen
                           WHERE chosen.workspace_id = $1 AND chosen.engagement_id = $2
                             AND chosen.scope_entry_id = entry.id))
         ORDER BY entry.name, entry.id LIMIT $5",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(from)
    .bind(through)
    .bind(READ_MAX)
    .bind(kinds)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Every responsibility of the program under its current name. One nobody was ever given, and one
/// whose holder left the workspace, is not held.
async fn responsibilities(
    connection: &mut PgConnection,
    workspace: &str,
) -> Result<Vec<Responsibility>, AppError> {
    let holders = responsibilities::holders(&mut *connection, workspace).await?;
    let names = sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT ON (responsibility) responsibility, name
         FROM program_responsibility_changes WHERE workspace_id = $1
         ORDER BY responsibility, revision DESC",
    )
    .bind(workspace)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(ResponsibilityKey::ALL
        .into_iter()
        .map(|key| Responsibility {
            name: names
                .iter()
                .find(|(named, _)| named == key.as_str())
                .map_or_else(|| key.default_name().to_owned(), |(_, name)| name.clone()),
            held: holders.contains_key(&key),
        })
        .collect())
}

/// Reads every record a draft may name. Lists that depend on the window use today while the
/// document has no dates yet; changes and incidents stay empty then, because no period is known.
/// Nothing after today is read, however far the window reaches: it has not happened.
pub(super) async fn read(
    connection: &mut PgConnection,
    workspace: &str,
    engagement: Option<&str>,
    details: &Details,
    window: Option<Window>,
) -> Result<Records, AppError> {
    let unavailable = errors::database_unavailable;
    let today: NaiveDate = sqlx::query_scalar("SELECT program_scope_today()")
        .fetch_one(&mut *connection)
        .await
        .map_err(unavailable)?;
    let (from, through) = window.map_or((today, today), |window| (window.from, window.through));
    let through = through.min(today);
    let from = from.min(through);

    let website =
        sqlx::query_scalar::<_, Option<String>>("SELECT website FROM workspaces WHERE id = $1")
            .bind(workspace)
            .fetch_optional(&mut *connection)
            .await
            .map_err(unavailable)?
            .flatten();
    let entities = scope(
        &mut *connection,
        workspace,
        engagement,
        (from, through),
        &["entity"],
    )
    .await?;
    let systems = scope(
        &mut *connection,
        workspace,
        engagement,
        (from, through),
        &["system", "environment"],
    )
    .await?;
    // Only what the public page shows is published: not while the page or this section is hidden.
    let commitments = sqlx::query_as::<_, (String, String)>(sqlx::AssertSqlSafe(format!(
        "SELECT title, description FROM trust_center_commitments
         WHERE workspace_id = $1 AND {}
           AND NOT EXISTS (SELECT 1 FROM trust_center_settings settings
                           WHERE settings.workspace_id = $1
                             AND 'commitments' = ANY(settings.hidden_sections))
         ORDER BY position",
        crate::trust_center::is_public_sql("$1")
    )))
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let connected = sqlx::query_scalar::<_, String>(
        "SELECT provider FROM connector_inventory
         WHERE workspace_id = $1 AND disconnected_at IS NULL ORDER BY provider",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?
    .iter()
    .filter_map(|provider| Provider::parse(provider))
    .map(provider_display_name)
    .collect();
    let responsibilities = responsibilities(&mut *connection, workspace).await?;
    // Each policy under the title of the revision in force on the window's last day.
    let policies = sqlx::query_scalar::<_, String>(
        "SELECT title FROM (
             SELECT DISTINCT ON (publication.policy_id) publication.policy_id, revision.title
             FROM program_policy_publications publication
             JOIN program_policies policy
               ON (policy.workspace_id, policy.id) = (publication.workspace_id, publication.policy_id)
              AND (policy.retired_at IS NULL OR (policy.retired_at AT TIME ZONE 'UTC')::date > $2)
             JOIN program_policy_revisions revision
               ON (revision.workspace_id, revision.policy_id, revision.revision)
                = (publication.workspace_id, publication.policy_id, publication.revision)
             WHERE publication.workspace_id = $1 AND publication.effective_from <= $2
             ORDER BY publication.policy_id, publication.effective_from DESC, publication.revision DESC
         ) in_force ORDER BY title, policy_id LIMIT $3",
    )
    .bind(workspace)
    .bind(through)
    .bind(READ_MAX)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let data_kinds = program_profile::read(&mut *connection, workspace)
        .await?
        .map(|profile| profile.answers.data_kinds)
        .unwrap_or_default();
    let categories = sqlx::query_scalar::<_, String>(
        "SELECT pack.name FROM framework_packs pack
         WHERE pack.workspace_id = $1 AND pack.framework LIKE 'aicpa-soc2-%' AND NOT pack.superseded
           AND COALESCE((SELECT activation.active FROM framework_pack_activations activation
                         WHERE (activation.workspace_id, activation.pack_id) = (pack.workspace_id, pack.id)
                         ORDER BY activation.id DESC LIMIT 1), false)
         ORDER BY pack.framework <> 'aicpa-soc2-security', pack.name",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let packs: Vec<i64> = sqlx::query_scalar(
        "SELECT pack.id FROM framework_packs pack
         WHERE pack.workspace_id = $1 AND pack.origin = 'shipped' AND pack.framework LIKE 'aicpa-soc2-%'
           AND COALESCE((SELECT activation.active FROM framework_pack_activations activation
                         WHERE (activation.workspace_id, activation.pack_id) = (pack.workspace_id, pack.id)
                         ORDER BY activation.id DESC LIMIT 1), false)",
    )
    .bind(workspace)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let not_applicable = applicability::listed(&mut *connection, workspace, &packs, None).await?;
    let controls = sqlx::query_as::<_, Control>(
        "SELECT control.external_code AS code,
                COALESCE((SELECT revision.definition->>'title' FROM program_control_revisions revision
                          WHERE (revision.workspace_id, revision.control_id) = (control.workspace_id, control.id)
                          ORDER BY revision.revision DESC LIMIT 1), control.title) AS title
         FROM program_controls control
         WHERE control.workspace_id = $1 AND control.retired_at IS NULL
           AND COALESCE((SELECT revision.definition->>'applicability' FROM program_control_revisions revision
                         WHERE (revision.workspace_id, revision.control_id) = (control.workspace_id, control.id)
                         ORDER BY revision.revision DESC LIMIT 1), control.applicability::text) = 'applicable'
           AND EXISTS (SELECT 1 FROM framework_requirement_mappings mapping
                       JOIN framework_pack_requirements requirement
                         ON (requirement.workspace_id, requirement.id) = (mapping.workspace_id, mapping.requirement_id)
                       JOIN framework_packs pack
                         ON (pack.workspace_id, pack.id) = (requirement.workspace_id, requirement.pack_id)
                       WHERE (mapping.workspace_id, mapping.control_id) = (control.workspace_id, control.id)
                         AND mapping.unmapped_at IS NULL AND pack.framework LIKE 'aicpa-soc2-%'
                         AND NOT pack.superseded
                         AND requirement.id NOT IN (SELECT requirement_id FROM requirements_not_applicable($1, NULL))
                         AND COALESCE((SELECT activation.active FROM framework_pack_activations activation
                                       WHERE (activation.workspace_id, activation.pack_id) = (pack.workspace_id, pack.id)
                                       ORDER BY activation.id DESC LIMIT 1), false))
         ORDER BY control.external_code NULLS LAST, control.id LIMIT $2",
    )
    .bind(workspace)
    .bind(READ_MAX)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    // Without vendors chosen on the audit: those in use that process data for the company.
    let vendors = sqlx::query_as::<_, Vendor>(
        "SELECT latest.name, latest.service, latest.country, latest.status = 'in_use' AS in_use
         FROM vendors vendor
         JOIN LATERAL (
             SELECT * FROM vendor_revisions revision
             WHERE (revision.workspace_id, revision.vendor_id) = (vendor.workspace_id, vendor.id)
             ORDER BY revision.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE vendor.workspace_id = $1
           AND CASE WHEN EXISTS (SELECT 1 FROM audit_engagement_vendors chosen
                                 WHERE chosen.workspace_id = $1 AND chosen.engagement_id = $2)
               THEN EXISTS (SELECT 1 FROM audit_engagement_vendors chosen
                            WHERE chosen.workspace_id = $1 AND chosen.engagement_id = $2
                              AND chosen.vendor_id = vendor.id)
               ELSE latest.status = 'in_use' AND latest.processing_role <> 'none' END
         ORDER BY latest.status <> 'in_use', latest.name, vendor.id LIMIT $3",
    )
    .bind(workspace)
    .bind(engagement)
    .bind(READ_MAX)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    let next_period = match details.period_through {
        None => None,
        Some(through) => sqlx::query_as::<_, (NaiveDate, NaiveDate)>(
            "SELECT period_from, period_until - 1 FROM audit_engagements
             WHERE workspace_id = $1 AND assurance_type = 'soc2_type2' AND revoked_at IS NULL
               AND period_from > $2
             ORDER BY period_from, id LIMIT 1",
        )
        .bind(workspace)
        .bind(through)
        .fetch_optional(&mut *connection)
        .await
        .map_err(unavailable)?,
    };

    let mut records = Records {
        website,
        entities,
        systems,
        commitments,
        connected,
        responsibilities,
        policies,
        policies_on: window
            .map(|window| window.through)
            .filter(|last| *last <= today),
        data_kinds,
        categories,
        not_applicable,
        controls,
        vendors,
        next_period,
        ..Records::default()
    };
    let Some(window) = window else {
        return Ok(records);
    };
    // An entry in scope since before the workspace recorded it has its own first day, so only
    // first and last days inside the window count as changes.
    records.scope_changes = sqlx::query_as::<_, ScopeChange>(
        "SELECT entry.name, change.entered, change.on_day
         FROM program_scope_periods period
         JOIN program_scope_current_entries entry
           ON (entry.workspace_id, entry.id) = (period.workspace_id, period.scope_entry_id)
         CROSS JOIN LATERAL (VALUES (true, period.in_scope_from), (false, period.retired_on))
             AS change (entered, on_day)
         WHERE period.workspace_id = $1 AND change.on_day > $2 AND change.on_day <= $3
         ORDER BY change.on_day, entry.name, change.entered LIMIT $4",
    )
    .bind(workspace)
    .bind(match details.bridge_through {
        // Every day after the report's period belongs to the letter.
        Some(_) => window.from - Days::new(1),
        None => window.from,
    })
    .bind(window.through.min(today))
    .bind(READ_MAX)
    .fetch_all(&mut *connection)
    .await
    .map_err(unavailable)?;
    records.incidents = sqlx::query_scalar(
        "SELECT count(*) FROM incidents
         WHERE workspace_id = $1 AND NOT is_exercise
           AND (detected_at AT TIME ZONE 'UTC')::date BETWEEN $2 AND $3",
    )
    .bind(workspace)
    .bind(window.from)
    .bind(window.through)
    .fetch_one(&mut *connection)
    .await
    .map_err(unavailable)?;
    records.vendor_changes = sqlx::query_scalar(
        "SELECT count(DISTINCT vendor_id) FROM vendor_revisions
         WHERE workspace_id = $1 AND change IN ('in_use', 'ended')
           AND (revised_at AT TIME ZONE 'UTC')::date BETWEEN $2 AND $3",
    )
    .bind(workspace)
    .bind(window.from)
    .bind(window.through)
    .fetch_one(&mut *connection)
    .await
    .map_err(unavailable)?;
    Ok(records)
}
