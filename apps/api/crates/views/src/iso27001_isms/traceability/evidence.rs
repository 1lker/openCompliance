use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};

use super::super::{
    PACK_ACTIVE, TraceAnnexACode, TraceAnnexASource, TraceCheckEvidence, TraceDocumentEvidence,
    TraceEvidenceItem, TraceManualEvidence, TracePolicyVersion,
};
use crate::{
    AppError,
    checks::CheckStatus,
    control_register::{
        LATEST_CONTROL_REVISION,
        evidence_items::{
            CONTROL_INTERVAL_JOIN, EvidenceItemDefinition, EvidenceItemStatus,
            current_control_revision_join_sql, item_asked_sql, item_state_with_fallback,
            latest_covering_evidence_on_sql, parse_interval,
        },
        evidence_links::counted_link_join,
        iso27001_soa,
    },
    errors::database_unavailable,
};

#[derive(FromRow)]
struct AnnexARefRow {
    control_id: i64,
    edition: String,
    code: String,
    source: String,
}

#[derive(FromRow)]
struct InForcePolicyRow {
    control_id: i64,
    policy_id: i64,
    title: String,
    revision: i32,
    effective_from: NaiveDate,
}

#[derive(FromRow)]
struct ControlItemRow {
    control_id: i64,
    id: i64,
    name: String,
    definition: DbJson<EvidenceItemDefinition>,
    latest_on: Option<NaiveDate>,
    /// The control's collection interval, for a periodic item that sets none of its own.
    control_interval: Option<String>,
}

#[derive(FromRow)]
struct ControlCheckRow {
    control_id: i64,
    check_id: String,
    title: String,
    result: CheckStatus,
    checked_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ControlDocumentRow {
    control_id: i64,
    document_id: i64,
    version: i32,
    title: String,
    evidence_on: NaiveDate,
}

#[derive(FromRow)]
struct ControlManualRow {
    control_id: i64,
    id: i64,
    title: String,
    evidence_on: NaiveDate,
}

#[derive(Default)]
pub(super) struct ControlEvidenceMaps {
    pub(super) annex_a_by_control: HashMap<i64, Vec<TraceAnnexACode>>,
    pub(super) policies_by_control: HashMap<i64, Vec<TracePolicyVersion>>,
    pub(super) items_by_control: HashMap<i64, Vec<TraceEvidenceItem>>,
    pub(super) checks_by_control: HashMap<i64, Vec<TraceCheckEvidence>>,
    pub(super) docs_by_control: HashMap<i64, Vec<TraceDocumentEvidence>>,
    pub(super) manual_by_control: HashMap<i64, Vec<TraceManualEvidence>>,
}

pub(super) async fn load_control_evidence(
    connection: &mut PgConnection,
    workspace_id: &str,
    today: NaiveDate,
    due_soon_days: Option<u16>,
    control_ids: &[i64],
) -> Result<ControlEvidenceMaps, AppError> {
    let mut maps = ControlEvidenceMaps::default();

    // 1. Annex A references with edition = '2022' from pack mappings + legacy control citations.
    let ref_rows: Vec<AnnexARefRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT m.control_id, lower(p.edition) AS edition, upper(r.identifier) AS code,
                'pack'::text AS source
         FROM framework_requirement_mappings m
         JOIN framework_pack_requirements r
           ON (r.workspace_id, r.id) = (m.workspace_id, m.requirement_id)
         JOIN framework_packs p
           ON (p.workspace_id, p.id) = (r.workspace_id, r.pack_id)
         WHERE m.workspace_id = $1
           AND m.control_id = ANY($2)
           AND m.unmapped_at IS NULL
           AND NOT p.superseded
           AND {PACK_ACTIVE}
           AND (p.legacy_framework = 'iso27001'
                OR lower(p.framework) IN ('iso-iec-27001', 'iso27001'))
           AND lower(p.edition) = '2022'
           AND upper(r.identifier) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'
         UNION ALL
         SELECT ref.control_id, lower(ref.edition) AS edition, upper(ref.reference_code) AS code,
                'citation'::text AS source
         FROM control_framework_references ref
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (ref.workspace_id, ref.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE ref.workspace_id = $1
           AND ref.control_id = ANY($2)
           AND ref.control_revision = COALESCE(latest.revision, 1)
           AND ref.framework = 'iso27001'
           AND lower(ref.edition) = '2022'
           AND upper(ref.reference_code) ~ '^A\\.[5-8]\\.[1-9][0-9]?$'"
    )))
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;

    let mut dedup_refs: HashMap<i64, BTreeMap<(String, String), TraceAnnexASource>> =
        HashMap::new();
    for row in ref_rows {
        if !iso27001_soa::is_valid_annex_a_code(&row.code) {
            continue;
        }
        let source = if row.source == "pack" {
            TraceAnnexASource::Pack
        } else {
            TraceAnnexASource::Citation
        };
        let entry = dedup_refs
            .entry(row.control_id)
            .or_default()
            .entry((row.code, row.edition))
            .or_insert(source);
        if source == TraceAnnexASource::Pack {
            *entry = TraceAnnexASource::Pack;
        }
    }
    for (cid, map) in dedup_refs {
        maps.annex_a_by_control.insert(
            cid,
            map.into_iter()
                .map(|((code, edition), source)| TraceAnnexACode {
                    edition,
                    code,
                    source,
                })
                .collect(),
        );
    }

    // 2. Linked in-force policy versions.
    let policy_rows: Vec<InForcePolicyRow> = sqlx::query_as(
        "SELECT DISTINCT ON (link.control_id, p.id)
                link.control_id,
                p.id AS policy_id,
                rev.title,
                s.in_force_revision AS revision,
                s.effective_from
         FROM program_policy_control_links link
         JOIN program_policies p
           ON (p.workspace_id, p.id) = (link.workspace_id, link.policy_id)
         JOIN program_policy_review_schedule s
           ON (s.workspace_id, s.policy_id) = (p.workspace_id, p.id)
         JOIN program_policy_revisions rev
           ON (rev.workspace_id, rev.policy_id, rev.revision)
            = (p.workspace_id, p.id, s.in_force_revision)
         WHERE link.workspace_id = $1
           AND link.control_id = ANY($2)
           AND link.unlinked_at IS NULL
           AND p.retired_at IS NULL
           AND s.in_force_revision IS NOT NULL
           AND s.effective_from IS NOT NULL
         ORDER BY link.control_id ASC, p.id ASC, link.id DESC",
    )
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    for row in policy_rows {
        maps.policies_by_control
            .entry(row.control_id)
            .or_default()
            .push(TracePolicyVersion {
                policy_id: row.policy_id.to_string(),
                title: row.title,
                revision: row.revision,
                effective_from: row.effective_from,
            });
    }

    // 3. Required active evidence items.
    let current_rev = current_control_revision_join_sql("i", None);
    let latest_on =
        latest_covering_evidence_on_sql("i", "latest.definition", "current_rev.revision", None);
    let item_rows: Vec<ControlItemRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT i.control_id,
                i.id,
                latest.definition->>'name' AS name,
                latest.definition,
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
         WHERE i.workspace_id = $1
           AND i.control_id = ANY($2)
           AND latest.status = 'active'
           AND latest.definition->>'need' = 'required'
           AND {asked}
         ORDER BY i.control_id ASC, i.id ASC",
        asked = item_asked_sql("i", None),
    )))
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    for row in item_rows {
        let (state, _) = item_state_with_fallback(
            &row.definition.0,
            row.control_interval.as_deref().and_then(parse_interval),
            EvidenceItemStatus::Active,
            row.latest_on,
            today,
            due_soon_days,
        );
        maps.items_by_control
            .entry(row.control_id)
            .or_default()
            .push(TraceEvidenceItem {
                id: row.id.to_string(),
                name: row.name,
                state,
            });
    }

    // 4. Pinned checks on latest control revision.
    let check_rows: Vec<ControlCheckRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT ON (link.control_id, counted.check_id)
                link.control_id,
                counted.check_id,
                link.check_title AS title,
                counted.result,
                counted.checked_at
         FROM control_evidence_links link
         {counted}
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (link.workspace_id, link.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE link.workspace_id = $1
           AND link.control_id = ANY($2)
           AND link.removed_at IS NULL AND link.control_revision = COALESCE(latest.revision, 1)
         ORDER BY link.control_id ASC, counted.check_id ASC,
                  CASE counted.result
                      WHEN 'failed' THEN 0
                      WHEN 'insufficient_evidence' THEN 1
                      WHEN 'passed' THEN 2
                      ELSE 3
                  END,
                  counted.checked_at DESC, link.id DESC",
        counted = counted_link_join("link", None),
    )))
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    for row in check_rows {
        maps.checks_by_control
            .entry(row.control_id)
            .or_default()
            .push(TraceCheckEvidence {
                check_id: row.check_id,
                title: row.title,
                result: row.result,
                checked_at: row.checked_at,
            });
    }

    // 5. Pinned documents on latest control revision.
    let doc_rows: Vec<ControlDocumentRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.control_id,
                p.document_id,
                p.document_version AS version,
                d.title,
                p.evidence_on
         FROM control_document_pins p
         JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (p.workspace_id, p.document_id)
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (p.workspace_id, p.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE p.workspace_id = $1
           AND p.control_id = ANY($2)
           AND p.removed_at IS NULL AND p.control_revision = COALESCE(latest.revision, 1)
         ORDER BY p.control_id ASC, p.evidence_on DESC, p.id DESC"
    )))
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    for row in doc_rows {
        maps.docs_by_control
            .entry(row.control_id)
            .or_default()
            .push(TraceDocumentEvidence {
                document_id: row.document_id.to_string(),
                version: row.version,
                title: Some(row.title),
                evidence_on: row.evidence_on,
            });
    }

    // 6. Manual evidence on latest control revision.
    let manual_rows: Vec<ControlManualRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT me.control_id,
                me.id,
                me.title,
                me.evidence_on
         FROM control_manual_evidence me
         JOIN program_controls c
           ON (c.workspace_id, c.id) = (me.workspace_id, me.control_id)
         {LATEST_CONTROL_REVISION}
         WHERE me.workspace_id = $1
           AND me.control_id = ANY($2)
           AND me.control_revision = COALESCE(latest.revision, 1)
         ORDER BY me.control_id ASC, me.evidence_on DESC, me.id DESC"
    )))
    .bind(workspace_id)
    .bind(control_ids)
    .fetch_all(&mut *connection)
    .await
    .map_err(database_unavailable)?;
    for row in manual_rows {
        maps.manual_by_control
            .entry(row.control_id)
            .or_default()
            .push(TraceManualEvidence {
                id: row.id.to_string(),
                control_id: row.control_id.to_string(),
                title: row.title,
                evidence_on: row.evidence_on,
            });
    }

    Ok(maps)
}
