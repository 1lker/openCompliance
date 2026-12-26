//! Database persistence, seeding, freezing, and read helpers for ISO 27001 SoA versions.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::NaiveDate;
use open_compliance_core::canonical_json::sha256_hex;
use serde::Serialize;
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    Iso27001SoaDetail, Iso27001SoaEntry, Iso27001SoaHeader, Iso27001SoaStatus, SoaLinkedControl,
    defaults::{self, ISO27001_EDITION, ISO27001_FRAMEWORK, SuggestedExclusion},
    export::Iso27001SoaExport,
};
use crate::{
    AppError, ErrorCode,
    access::Member,
    control_register::{
        LATEST_CONTROL_REVISION, ORIGINAL_DEFINITION, TODAY_UTC,
        applicability_statements::ImplementationStatus,
        evidence_items::{
            CONTROL_INTERVAL_JOIN, EvidenceItemDefinition, EvidenceItemState, EvidenceItemStatus,
            current_control_revision_join_sql, item_state_with_fallback,
            latest_covering_evidence_on_sql, parse_interval,
        },
        evidence_links::counted_link_join,
        evidence_schedule,
        starter_controls::library,
    },
    custom_rules::check_not_reported,
    errors::{self, conflict, not_found},
    people::person_sql,
};

pub(crate) const HEADER_SELECT: &str = concat!(
    "v.id::text AS id, v.version_number, v.status, v.title, v.edition, v.revision,
     COALESCE(counts.applicable_count, 0)::integer AS applicable_count,
     COALESCE(counts.excluded_count, 0)::integer AS excluded_count,
     COALESCE(counts.missing_justification_count, 0)::integer AS missing_justification_count,
     COALESCE(counts.implemented_count, 0)::integer AS implemented_count,
     COALESCE(counts.in_progress_count, 0)::integer AS in_progress_count,
     COALESCE(counts.not_implemented_count, 0)::integer AS not_implemented_count,
     COALESCE(counts.unlinked_applicable_count, 0)::integer AS unlinked_applicable_count,
     v.created_at, v.created_by_member_id, ",
    person_sql!("v.workspace_id", "v.created_by_member_id"),
    " AS created_by,
     v.updated_at, v.updated_by_member_id, ",
    person_sql!("v.workspace_id", "v.updated_by_member_id"),
    " AS updated_by,
     v.approved_at, v.approved_by_member_id, ",
    person_sql!("v.workspace_id", "v.approved_by_member_id"),
    " AS approved_by,
     v.single_operator, v.approval_note, v.content_digest, v.seeded_from_adopted"
);

pub(crate) const HEADER_COUNTS_JOIN: &str = "LEFT JOIN LATERAL (
    SELECT
        count(*) FILTER (WHERE e.applicable) AS applicable_count,
        count(*) FILTER (WHERE NOT e.applicable) AS excluded_count,
        count(*) FILTER (
            WHERE NOT e.applicable AND (e.justification IS NULL OR btrim(e.justification) = '')
        ) AS missing_justification_count,
        count(*) FILTER (WHERE e.applicable AND e.implementation_status = 'implemented') AS implemented_count,
        count(*) FILTER (WHERE e.applicable AND e.implementation_status = 'in_progress') AS in_progress_count,
        count(*) FILTER (WHERE e.applicable AND e.implementation_status = 'not_implemented') AS not_implemented_count,
        count(*) FILTER (
            WHERE e.applicable AND jsonb_array_length(e.linked_controls) = 0
        ) AS unlinked_applicable_count
    FROM iso27001_soa_entries e
    WHERE (e.workspace_id, e.soa_version_id) = (v.workspace_id, v.id)
) counts ON TRUE";

const ENTRY_SELECT: &str = "
    annex_a_code,
    annex_a_title,
    split_part(annex_a_code, '.', 1) || '.' || split_part(annex_a_code, '.', 2) AS domain,
    position,
    applicable,
    justification,
    implementation_status,
    linked_controls,
    suggested_exclusion";

/// Summary of the workspace's ISO 27001 Statements of Applicability for the ISMS overview.
#[derive(Clone, Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Iso27001SoaSummary {
    #[schema(required = true)]
    pub latest_approved: Option<Iso27001SoaHeader>,
    #[schema(required = true)]
    pub active_draft: Option<Iso27001SoaHeader>,
    pub approved_count: i64,
    pub can_seed_from_adopted: bool,
    pub adopted_iso_control_count: i64,
}

#[derive(Clone)]
pub(crate) struct NewSoaEntry {
    pub(crate) annex_a_code: String,
    pub(crate) annex_a_title: String,
    pub(crate) position: i32,
    pub(crate) applicable: bool,
    pub(crate) justification: Option<String>,
    pub(crate) implementation_status: Option<ImplementationStatus>,
    pub(crate) linked_controls: Vec<SoaLinkedControl>,
    pub(crate) suggested_exclusion: Option<SuggestedExclusion>,
}

#[derive(FromRow)]
pub(crate) struct VersionLockRow {
    pub(crate) id: i64,
    pub(crate) version_number: i32,
    pub(crate) status: Iso27001SoaStatus,
    pub(crate) title: String,
    pub(crate) edition: String,
    pub(crate) revision: i32,
    pub(crate) created_by_member_id: String,
    pub(crate) updated_by_member_id: String,
    pub(crate) approved_by_member_id: Option<String>,
    pub(crate) approved_request_id: Option<String>,
    pub(crate) single_operator: bool,
    pub(crate) approval_note: Option<String>,
    pub(crate) request_digest: Vec<u8>,
}

#[derive(FromRow)]
struct ControlBrief {
    id: i64,
    revision: i32,
    title: String,
}

#[derive(FromRow)]
struct MappedPackControl {
    annex_a_code: String,
    control_id: i64,
    control_revision: i32,
    control_title: String,
}

#[derive(FromRow)]
struct AdoptedStarterRow {
    library_entry_id: String,
    control_id: Option<i64>,
    control_revision: Option<i32>,
    control_title: Option<String>,
}

#[derive(FromRow)]
struct LiveControlState {
    id: i64,
    excluded: bool,
    freshness_state: String,
    active_item_count: i64,
    pinned_check_count: i64,
    failing_check_count: i64,
}

#[derive(FromRow)]
struct RequiredItemRow {
    control_id: i64,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
    /// The control's collection interval, for a periodic item that sets none of its own.
    control_interval: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DigestLinkedControl<'a> {
    control_id: &'a str,
    control_revision: i32,
    control_title: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DigestEntry<'a> {
    annex_a_code: &'a str,
    annex_a_title: &'a str,
    position: i32,
    applicable: bool,
    justification: Option<&'a str>,
    implementation_status: Option<ImplementationStatus>,
    linked_controls: Vec<DigestLinkedControl<'a>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DigestPayload<'a> {
    edition: &'a str,
    version_number: i32,
    title: &'a str,
    entries: Vec<DigestEntry<'a>>,
}

pub(crate) fn compute_content_digest(
    edition: &str,
    version_number: i32,
    title: &str,
    entries: &[Iso27001SoaEntry],
) -> Result<String, AppError> {
    let mut ordered: Vec<&Iso27001SoaEntry> = entries.iter().collect();
    ordered.sort_by_key(|entry| entry.position);
    let payload = DigestPayload {
        edition,
        version_number,
        title,
        entries: ordered
            .into_iter()
            .map(|entry| DigestEntry {
                annex_a_code: &entry.annex_a_code,
                annex_a_title: &entry.annex_a_title,
                position: entry.position,
                applicable: entry.applicable,
                justification: entry.justification.as_deref(),
                implementation_status: entry.implementation_status,
                linked_controls: entry
                    .linked_controls
                    .iter()
                    .map(|control| DigestLinkedControl {
                        control_id: &control.control_id,
                        control_revision: control.control_revision,
                        control_title: &control.control_title,
                    })
                    .collect(),
            })
            .collect(),
    };
    let bytes = serde_json::to_vec(&payload)
        .map_err(|_| AppError::internal(ErrorCode::ApplicabilityStatementUnavailable))?;
    Ok(sha256_hex(&bytes))
}

pub(crate) async fn record_event(
    connection: &mut PgConnection,
    member: &Member,
    kind: &str,
    version_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events (workspace_id, member_id, kind, audit_item_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(kind)
    .bind(version_id.to_string())
    .execute(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(())
}

/// Records that `member` edited the draft, so they cannot approve it independently.
pub(crate) async fn record_draft_editor(
    connection: &mut PgConnection,
    member: &Member,
    version_id: i64,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO iso27001_soa_draft_editors (workspace_id, soa_version_id, member_id)
         VALUES ($1, $2, $3)
         ON CONFLICT DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(version_id)
    .bind(&member.member_id)
    .execute(connection)
    .await
    .map_err(errors::database_input)?;
    Ok(())
}

/// Whether `member` created or edited the draft, themselves or through a service account they
/// issued. As for a policy, every editor counts, not only the latest.
pub(crate) async fn wrote_draft(
    connection: &mut PgConnection,
    member: &Member,
    draft: &VersionLockRow,
) -> Result<bool, AppError> {
    let independent = crate::independence::predicate("$1::text", "writer.member_id", "$2::text");
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT EXISTS (
             SELECT 1 FROM (
                 SELECT member_id FROM iso27001_soa_draft_editors
                 WHERE workspace_id = $1 AND soa_version_id = $3
                 UNION ALL SELECT $4::text
                 UNION ALL SELECT $5::text
             ) writer
             WHERE NOT {independent}
         )"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(draft.id)
    .bind(&draft.created_by_member_id)
    .bind(&draft.updated_by_member_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

/// Serializes SoA version creation within one workspace without conflicting with FK `FOR KEY SHARE`
/// locks on `workspaces` acquired by retention rule/run writes under `L2`/`L3`.
pub(crate) async fn lock_workspace(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<(), AppError> {
    sqlx::query("SELECT id FROM workspaces WHERE id = $1 FOR NO KEY UPDATE")
        .bind(workspace_id)
        .fetch_optional(connection)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(not_found)?;
    Ok(())
}

pub(crate) async fn find_by_create_request(
    connection: &mut PgConnection,
    workspace_id: &str,
    member_id: &str,
    request_id: &str,
) -> Result<Option<VersionLockRow>, AppError> {
    sqlx::query_as(
        "SELECT id, version_number, status, title, edition, revision,
                created_by_member_id, updated_by_member_id, approved_by_member_id,
                approved_request_id,
                single_operator, approval_note, request_digest
         FROM iso27001_soa_versions
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(workspace_id)
    .bind(member_id)
    .bind(request_id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn lock_version(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<VersionLockRow, AppError> {
    sqlx::query_as(
        "SELECT id, version_number, status, title, edition, revision,
                created_by_member_id, updated_by_member_id, approved_by_member_id,
                approved_request_id,
                single_operator, approval_note, request_digest
         FROM iso27001_soa_versions
         WHERE workspace_id = $1 AND id = $2
         FOR UPDATE",
    )
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub(crate) async fn has_active_draft(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<bool, AppError> {
    sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM iso27001_soa_versions
             WHERE workspace_id = $1 AND status = 'draft'
         )",
    )
    .bind(workspace_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn next_version_number(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<i32, AppError> {
    let latest: i32 = sqlx::query_scalar(
        "SELECT COALESCE(max(version_number), 0)
         FROM iso27001_soa_versions
         WHERE workspace_id = $1",
    )
    .bind(workspace_id)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    latest
        .checked_add(1)
        .ok_or_else(|| conflict(ErrorCode::RevisionLimitReached))
}

pub async fn read_header(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<Iso27001SoaHeader, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM iso27001_soa_versions v
         {HEADER_COUNTS_JOIN}
         WHERE v.workspace_id = $1 AND v.id = $2"
    )))
    .bind(workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)
}

pub(crate) async fn read_entries_raw(
    connection: &mut PgConnection,
    workspace_id: &str,
    version_id: i64,
) -> Result<Vec<Iso27001SoaEntry>, AppError> {
    let mut entries: Vec<Iso27001SoaEntry> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ENTRY_SELECT}
         FROM iso27001_soa_entries
         WHERE workspace_id = $1 AND soa_version_id = $2
         ORDER BY position ASC"
    )))
    .bind(workspace_id)
    .bind(version_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    for entry in &mut entries {
        for link in &mut entry.linked_controls {
            link.evidence_defined = None;
            link.readiness_state = None;
        }
    }
    Ok(entries)
}

/// Populates live `evidenceDefined` and `readinessState` on linked controls for operator-viewed
/// draft versions ONLY. Approved versions, reviewer reads, and exports MUST NOT call this.
pub(crate) async fn enrich_draft_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
    entries: &mut [Iso27001SoaEntry],
    due_soon_days: Option<u16>,
) -> Result<(), AppError> {
    let mut control_ids: BTreeSet<i64> = BTreeSet::new();
    for entry in entries.iter() {
        for link in &entry.linked_controls {
            if let Ok(id) = link.control_id.parse::<i64>() {
                control_ids.insert(id);
            }
        }
    }
    if control_ids.is_empty() {
        return Ok(());
    }
    let today: NaiveDate = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let ids: Vec<i64> = control_ids.into_iter().collect();
    let freshness = evidence_schedule::freshness_join(
        "c.workspace_id",
        "c.id",
        "snapshot.revision",
        "snapshot.definition",
    );
    let own_tests_not_passing = evidence_schedule::own_tests_not_passing("c.workspace_id", "c.id");
    let counted = counted_link_join("link", None);
    let not_reported = check_not_reported(
        "link.workspace_id",
        "counted.check_id",
        "statement_timestamp()",
        None,
    );
    let rows: Vec<LiveControlState> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id,
                COALESCE(latest.definition->>'applicability', c.applicability::text) = 'excluded' AS excluded,
                freshness.freshness AS freshness_state,
                (SELECT count(*)::bigint
                 FROM control_evidence_items i
                 CROSS JOIN LATERAL (
                     SELECT r.status FROM control_evidence_item_revisions r
                     WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
                     ORDER BY r.revision DESC LIMIT 1
                 ) item_latest
                 WHERE i.workspace_id = c.workspace_id AND i.control_id = c.id
                   AND item_latest.status = 'active') AS active_item_count,
                (SELECT count(*)::bigint
                 FROM control_evidence_links link
                     {counted}
                 WHERE (link.workspace_id, link.control_id, link.control_revision)
                     = (c.workspace_id, c.id, snapshot.revision)
                   AND link.removed_at IS NULL AND counted.result <> 'not_applicable') AS pinned_check_count,
                (SELECT count(*)::bigint
                 FROM (
                     SELECT DISTINCT ON (counted.check_id)
                            counted.result::text AS result,
                            {not_reported} AS not_reported
                     FROM control_evidence_links link
                     {counted}
                     WHERE (link.workspace_id, link.control_id, link.control_revision)
                         = (c.workspace_id, c.id, snapshot.revision)
                       AND link.removed_at IS NULL AND link.result <> 'not_applicable'
                     ORDER BY counted.check_id,
                              CASE counted.result WHEN 'failed' THEN 0 WHEN 'insufficient_evidence' THEN 1
                                               WHEN 'passed' THEN 2 ELSE 3 END,
                              counted.checked_at DESC, link.id DESC
                 ) pinned
                 WHERE pinned.result IN ('failed', 'insufficient_evidence')
                    OR (pinned.result = 'passed' AND pinned.not_reported)) + {own_tests_not_passing} AS failing_check_count
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         CROSS JOIN LATERAL (
             SELECT COALESCE(latest.revision, 1) AS revision,
                    COALESCE(latest.definition, {ORIGINAL_DEFINITION}) AS definition
         ) snapshot
         {freshness}
         WHERE c.workspace_id = $1 AND c.id = ANY($2)"
    )))
    .bind(workspace_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let current_rev = current_control_revision_join_sql("i", None);
    let latest_on =
        latest_covering_evidence_on_sql("i", "latest.definition", "current_rev.revision", None);
    let required_items: Vec<RequiredItemRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.control_id, latest.definition,
                {latest_on} AS latest_on,
                control_interval.value AS control_interval
         FROM control_evidence_items i
         {current_rev}
         {CONTROL_INTERVAL_JOIN}
         CROSS JOIN LATERAL (
             SELECT r.definition, r.status FROM control_evidence_item_revisions r
             WHERE (r.workspace_id, r.item_id) = (i.workspace_id, i.id)
             ORDER BY r.revision DESC LIMIT 1
         ) latest
         WHERE i.workspace_id = $1 AND i.control_id = ANY($2)
           AND latest.status = 'active' AND latest.definition->>'need' = 'required'",
    )))
    .bind(workspace_id)
    .bind(&ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut missing_or_stale_doc: HashSet<i64> = HashSet::new();
    let mut due_soon_doc: HashSet<i64> = HashSet::new();
    for item in required_items {
        let (state, _) = item_state_with_fallback(
            &item.definition.0,
            item.control_interval.as_deref().and_then(parse_interval),
            EvidenceItemStatus::Active,
            item.latest_on,
            today,
            due_soon_days,
        );
        match state {
            EvidenceItemState::Missing | EvidenceItemState::Stale => {
                missing_or_stale_doc.insert(item.control_id);
            }
            EvidenceItemState::DueSoon => {
                due_soon_doc.insert(item.control_id);
            }
            EvidenceItemState::Current | EvidenceItemState::NotApplicable => {}
        }
    }

    let by_id: HashMap<i64, LiveControlState> = rows.into_iter().map(|row| (row.id, row)).collect();
    for entry in entries.iter_mut() {
        for link in &mut entry.linked_controls {
            let Ok(id) = link.control_id.parse::<i64>() else {
                continue;
            };
            if let Some(state) = by_id.get(&id) {
                let evidence_not_defined = !state.excluded
                    && state.active_item_count == 0
                    && state.pinned_check_count == 0
                    && state.freshness_state == "never_provided";
                let readiness_state = if state.excluded {
                    "excluded"
                } else if state.freshness_state == "never_provided"
                    || state.freshness_state == "stale"
                    || state.failing_check_count > 0
                    || missing_or_stale_doc.contains(&id)
                {
                    "lacking"
                } else if state.freshness_state == "due_soon" || due_soon_doc.contains(&id) {
                    "due_soon"
                } else {
                    "current"
                };
                link.evidence_defined = Some(!evidence_not_defined);
                link.readiness_state = Some(readiness_state.to_owned());
            }
        }
    }
    Ok(())
}

/// Reads an approved ISO 27001 SoA version without live draft fields (for engagement reads).
/// Returns `404` when absent or foreign workspace, and `409 iso27001_soa_not_approved` on a draft.
pub async fn read_approved_detail(
    connection: &mut PgConnection,
    member: Member,
    id: i64,
) -> Result<Iso27001SoaDetail, AppError> {
    let version = read_header(connection, &member.workspace_id, id).await?;
    if version.status != Iso27001SoaStatus::Approved {
        return Err(conflict(ErrorCode::Iso27001SoaNotApproved));
    }
    let entries = read_entries_raw(connection, &member.workspace_id, id).await?;
    Ok(Iso27001SoaDetail {
        access: member,
        version,
        entries,
    })
}

/// Reads an approved ISO 27001 SoA export payload without live draft fields (for download & handoff).
pub async fn read_approved_export(
    connection: &mut PgConnection,
    workspace_id: &str,
    id: i64,
) -> Result<Iso27001SoaExport, AppError> {
    let version = read_header(connection, workspace_id, id).await?;
    if version.status != Iso27001SoaStatus::Approved {
        return Err(conflict(ErrorCode::Iso27001SoaNotApproved));
    }
    let entries = read_entries_raw(connection, workspace_id, id).await?;
    Ok(Iso27001SoaExport {
        format_version: 1,
        version,
        entries,
    })
}

/// Counts adopted workspace starter controls that map to ISO/IEC 27001:2022 Annex A controls.
pub async fn count_adopted_iso_controls(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<i64, AppError> {
    let library = library::shipped()?;
    let rows = read_adopted_starters(connection, workspace_id).await?;
    let count = rows
        .into_iter()
        .filter(|row| {
            row.control_id.is_some()
                && library.entry(&row.library_entry_id).is_some_and(|entry| {
                    entry
                        .codes(ISO27001_FRAMEWORK, ISO27001_EDITION)
                        .iter()
                        .any(|code| defaults::is_valid_annex_a_code(code))
                })
        })
        .count();
    i64::try_from(count).map_err(|_| AppError::internal(ErrorCode::AccessUnavailable))
}

/// Summarises the workspace's ISO 27001 Statements of Applicability for the ISMS overview.
pub async fn read_summary(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Iso27001SoaSummary, AppError> {
    let latest_approved = sqlx::query_as::<_, Iso27001SoaHeader>(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM iso27001_soa_versions v
         {HEADER_COUNTS_JOIN}
         WHERE v.workspace_id = $1 AND v.status = 'approved'
         ORDER BY v.version_number DESC
         LIMIT 1"
    )))
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let active_draft = sqlx::query_as::<_, Iso27001SoaHeader>(sqlx::AssertSqlSafe(format!(
        "SELECT {HEADER_SELECT}
         FROM iso27001_soa_versions v
         {HEADER_COUNTS_JOIN}
         WHERE v.workspace_id = $1 AND v.status = 'draft'
         LIMIT 1"
    )))
    .bind(workspace_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let approved_count: i64 = sqlx::query_scalar(
        "SELECT count(*)::bigint FROM iso27001_soa_versions
         WHERE workspace_id = $1 AND status = 'approved'",
    )
    .bind(workspace_id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let adopted_iso_control_count = count_adopted_iso_controls(connection, workspace_id).await?;
    let can_seed_from_adopted = adopted_iso_control_count > 0 && active_draft.is_none();

    Ok(Iso27001SoaSummary {
        latest_approved,
        active_draft,
        approved_count,
        can_seed_from_adopted,
        adopted_iso_control_count,
    })
}

async fn read_adopted_starters(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<AdoptedStarterRow>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT ON (entry.library_entry_id)
                entry.library_entry_id,
                entry.control_id,
                CASE WHEN c.id IS NULL THEN NULL ELSE COALESCE(latest.revision, 1) END AS control_revision,
                CASE WHEN c.id IS NULL THEN NULL ELSE COALESCE(latest.definition->>'title', c.title) END AS control_title
         FROM control_adoption_entries entry
         LEFT JOIN program_controls c
           ON (c.workspace_id, c.id) = (entry.workspace_id, entry.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE entry.workspace_id = $1 AND entry.library_entry_id IS NOT NULL
         ORDER BY entry.library_entry_id, entry.control_id IS NULL, entry.id DESC"
    )))
    .bind(workspace_id)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

pub(crate) async fn read_iso_pack_mapped_controls(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<HashMap<String, Vec<SoaLinkedControl>>, AppError> {
    let rows: Vec<MappedPackControl> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT ON (r.identifier, c.id)
                r.identifier AS annex_a_code,
                c.id AS control_id,
                COALESCE(latest.revision, 1) AS control_revision,
                COALESCE(latest.definition->>'title', c.title) AS control_title
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r
           ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN framework_packs p
           ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (m.workspace_id, m.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE m.workspace_id = $1
           AND m.unmapped_at IS NULL
           AND p.origin = 'shipped'
           AND p.framework = $2
           AND p.edition = $3
           AND COALESCE(
               (SELECT a.active FROM framework_pack_activations a
                WHERE (a.workspace_id, a.pack_id) = (p.workspace_id, p.id)
                ORDER BY a.id DESC LIMIT 1),
               false
           )
           AND r.identifier ~ '^A\\.[5-8]\\.[1-9][0-9]?$'
         ORDER BY r.identifier, c.id"
    )))
    .bind(workspace_id)
    .bind(ISO27001_FRAMEWORK)
    .bind(ISO27001_EDITION)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut by_code: HashMap<String, Vec<SoaLinkedControl>> = HashMap::new();
    for row in rows {
        by_code
            .entry(row.annex_a_code)
            .or_default()
            .push(SoaLinkedControl {
                control_id: row.control_id.to_string(),
                control_revision: row.control_revision,
                control_title: row.control_title,
                evidence_defined: None,
                readiness_state: None,
            });
    }
    Ok(by_code)
}

pub(crate) async fn build_blank_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<NewSoaEntry>, AppError> {
    let mapped = read_iso_pack_mapped_controls(connection, workspace_id).await?;
    Ok(defaults::annex_a_controls()
        .iter()
        .map(|spec| NewSoaEntry {
            annex_a_code: spec.code.clone(),
            annex_a_title: spec.title.clone(),
            position: spec.position,
            applicable: true,
            justification: None,
            implementation_status: None,
            linked_controls: mapped.get(&spec.code).cloned().unwrap_or_default(),
            suggested_exclusion: None,
        })
        .collect())
}

pub(crate) async fn build_seeded_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
) -> Result<Vec<NewSoaEntry>, AppError> {
    let library = library::shipped()?;
    let adopted_rows = read_adopted_starters(connection, workspace_id).await?;

    let mut iso_adopted_count = 0_usize;
    let mut starters_by_code: HashMap<String, Vec<String>> = HashMap::new();
    let mut adopted_controls_by_code: HashMap<String, BTreeMap<i64, SoaLinkedControl>> =
        HashMap::new();

    for row in adopted_rows {
        let (Some(control_id), Some(control_revision), Some(control_title)) =
            (row.control_id, row.control_revision, row.control_title)
        else {
            continue;
        };
        let Some(entry) = library.entry(&row.library_entry_id) else {
            continue;
        };
        let annex_a_codes: Vec<&String> = entry
            .codes(ISO27001_FRAMEWORK, ISO27001_EDITION)
            .iter()
            .filter(|code| defaults::is_valid_annex_a_code(code))
            .collect();
        if annex_a_codes.is_empty() {
            continue;
        }
        iso_adopted_count += 1;
        for code in annex_a_codes {
            starters_by_code
                .entry(code.clone())
                .or_default()
                .push(row.library_entry_id.clone());
            adopted_controls_by_code
                .entry(code.clone())
                .or_default()
                .insert(
                    control_id,
                    SoaLinkedControl {
                        control_id: control_id.to_string(),
                        control_revision,
                        control_title: control_title.clone(),
                        evidence_defined: None,
                        readiness_state: None,
                    },
                );
        }
    }

    if iso_adopted_count == 0 {
        return Err(conflict(ErrorCode::Iso27001NoAdoptedControls));
    }

    let pack_mapped = read_iso_pack_mapped_controls(connection, workspace_id).await?;
    let mut entries = Vec::with_capacity(defaults::annex_a_controls().len());

    for spec in defaults::annex_a_controls() {
        let mut linked_by_id: BTreeMap<i64, SoaLinkedControl> = adopted_controls_by_code
            .remove(&spec.code)
            .unwrap_or_default();
        if let Some(mapped_controls) = pack_mapped.get(&spec.code) {
            for link in mapped_controls {
                if let Ok(id) = link.control_id.parse::<i64>() {
                    linked_by_id.entry(id).or_insert_with(|| link.frozen());
                }
            }
        }
        let matched_starters = starters_by_code
            .get(&spec.code)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let suggested_exclusion = defaults::select_suggested_exclusion(matched_starters);
        entries.push(NewSoaEntry {
            annex_a_code: spec.code.clone(),
            annex_a_title: spec.title.clone(),
            position: spec.position,
            applicable: true,
            justification: None,
            implementation_status: None,
            linked_controls: linked_by_id.into_values().collect(),
            suggested_exclusion,
        });
    }

    Ok(entries)
}

pub(crate) async fn insert_entries(
    connection: &mut PgConnection,
    workspace_id: &str,
    version_id: i64,
    entries: &[NewSoaEntry],
) -> Result<(), AppError> {
    for entry in entries {
        let frozen_links: Vec<SoaLinkedControl> = entry
            .linked_controls
            .iter()
            .map(SoaLinkedControl::frozen)
            .collect();
        sqlx::query(
            "INSERT INTO iso27001_soa_entries
                (workspace_id, soa_version_id, annex_a_code, annex_a_title, position,
                 applicable, justification, implementation_status, linked_controls, suggested_exclusion)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(workspace_id)
        .bind(version_id)
        .bind(&entry.annex_a_code)
        .bind(&entry.annex_a_title)
        .bind(entry.position)
        .bind(entry.applicable)
        .bind(&entry.justification)
        .bind(entry.implementation_status)
        .bind(DbJson(&frozen_links))
        .bind(entry.suggested_exclusion.as_ref().map(DbJson))
        .execute(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    }
    Ok(())
}

pub(crate) async fn resolve_controls(
    connection: &mut PgConnection,
    workspace_id: &str,
    ids: &[i64],
) -> Result<HashMap<i64, SoaLinkedControl>, AppError> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let rows: Vec<ControlBrief> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT c.id,
                COALESCE(latest.revision, 1) AS revision,
                COALESCE(latest.definition->>'title', c.title) AS title
         FROM program_controls c
         {LATEST_CONTROL_REVISION}
         WHERE c.workspace_id = $1 AND c.id = ANY($2)
         ORDER BY c.id"
    )))
    .bind(workspace_id)
    .bind(ids)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut found = HashMap::with_capacity(rows.len());
    for row in rows {
        found.insert(
            row.id,
            SoaLinkedControl {
                control_id: row.id.to_string(),
                control_revision: row.revision,
                control_title: row.title,
                evidence_defined: None,
                readiness_state: None,
            },
        );
    }
    for id in ids {
        if !found.contains_key(id) {
            return Err(not_found());
        }
    }
    Ok(found)
}
