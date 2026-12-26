//! Atomic database execution, content-digest deduplication, and persisted report reads for
//! platform migrations.
//!
//! No-inferred-pass invariant: this module NEVER inserts into `checks`,
//! `connector_check_records`, `custom_rule_results`, `control_evidence_links`,
//! `program_policy_reviews`, or `program_policy_publications`.

use std::collections::{BTreeMap, HashMap};

use axum::http::StatusCode;
use chrono::{DateTime, NaiveDate, Utc};
use futures_util::{TryStreamExt, stream};
use serde_json::{Value, json};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as DbJson};

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{self, conflict, not_found},
    evidence_documents::{self, Classification, settings::DocumentLimits},
    framework_packs::{Origin, packs},
    malware_scan,
    people::{PersonRef, person_sql},
};

use super::{
    archive::{
        AttachmentPayload, ParsedArchive, sanitize_json_value, sanitize_single_line, truncate_chars,
    },
    constants::{
        DEFAULT_REPORT_PAGE_SIZE, EXTERNAL_CODE_MAX, FILES_SCANNED_AT_ONCE,
        MIGRATION_REQUEST_PREFIX, SOURCE_ID_MAX, TEXT_MAX,
    },
    drata_plan::plan_drata_with_snapshot,
    drata_snapshot::ParsedDrataSnapshot,
    plan::{
        MigrationOptions, MigrationPlan, PackKey, PackOriginKey, WorkspaceSnapshot,
        load_workspace_snapshot_for, plan_with_snapshot,
    },
    types::{
        MigrationCounts, MigrationFindingCategory, MigrationImportStatus, MigrationImportSummary,
        MigrationLinkDisposition, MigrationObservationPeriod, MigrationReportResponse,
        MigrationSourceLink, MigrationSourcePlatform, MigrationUnresolvedItem, checked_inc,
    },
};

const IMPORT_SUMMARY_SELECT: &str = concat!(
    "SELECT i.id::text AS id, i.source_platform, i.source_workspace_id, i.source_workspace_name,
        i.archive_file_name, 'sha256:' || i.archive_digest AS archive_digest,
        i.observation_period_from, i.observation_period_until, i.observation_as_of_on,
        i.include_outside_period_evidence, i.default_classification, i.default_next_review_on,
        i.status, i.summary_counts, i.imported_by_member_id, i.imported_at, ",
    person_sql!("i.workspace_id", "i.imported_by_member_id"),
    " AS imported_by
     FROM migration_imports i
     WHERE i.workspace_id = $1"
);

#[derive(FromRow)]
struct ImportSummaryRow {
    id: String,
    source_platform: String,
    source_workspace_id: String,
    source_workspace_name: Option<String>,
    archive_file_name: Option<String>,
    archive_digest: String,
    observation_period_from: Option<NaiveDate>,
    observation_period_until: Option<NaiveDate>,
    observation_as_of_on: Option<NaiveDate>,
    include_outside_period_evidence: bool,
    default_classification: Classification,
    default_next_review_on: NaiveDate,
    status: String,
    #[sqlx(json)]
    summary_counts: MigrationCounts,
    imported_by_member_id: String,
    imported_at: DateTime<Utc>,
    #[sqlx(json)]
    imported_by: PersonRef,
}

impl ImportSummaryRow {
    fn into_summary(self) -> Result<MigrationImportSummary, AppError> {
        let source_platform =
            MigrationSourcePlatform::parse(&self.source_platform).ok_or_else(|| {
                errors::database_unavailable(sqlx::Error::Protocol("unknown platform".into()))
            })?;
        let status = MigrationImportStatus::parse(&self.status).ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("unknown status".into()))
        })?;
        Ok(MigrationImportSummary {
            id: self.id,
            source_platform,
            source_workspace_id: self.source_workspace_id,
            source_workspace_name: self.source_workspace_name,
            archive_file_name: self.archive_file_name,
            archive_digest: self.archive_digest,
            observation_period: MigrationObservationPeriod::from_columns(
                self.observation_period_from,
                self.observation_period_until,
                self.observation_as_of_on,
            ),
            include_outside_period_evidence: self.include_outside_period_evidence,
            default_classification: self.default_classification,
            default_next_review_on: self.default_next_review_on,
            status,
            imported_at: self.imported_at,
            imported_by_member_id: self.imported_by_member_id,
            imported_by: self.imported_by,
            counts: self.summary_counts,
        })
    }
}

#[derive(FromRow)]
struct RequestReplayRow {
    id: i64,
    source_platform: String,
    archive_digest: String,
    observation_period_from: Option<NaiveDate>,
    observation_period_until: Option<NaiveDate>,
    observation_as_of_on: Option<NaiveDate>,
    include_outside_period_evidence: bool,
    default_classification: Classification,
    default_next_review_on: NaiveDate,
}

#[derive(FromRow)]
struct SourceLinkRow {
    id: i64,
    source_entity_type: String,
    source_id: String,
    source_version: String,
    source_code: Option<String>,
    source_label: String,
    target_entity_type: String,
    target_id: String,
    target_version_or_revision: Option<String>,
    content_digest: Option<String>,
    disposition: String,
    framework_key: Option<String>,
}

#[derive(FromRow)]
struct UnresolvedItemRow {
    id: i64,
    source_entity_type: String,
    source_id: String,
    source_label: String,
    category: String,
    reason_code: String,
    detail: String,
    governing_date: Option<NaiveDate>,
    framework_key: Option<String>,
}

/// Lists persisted migration imports for the workspace, newest first.
pub(crate) async fn list_imports(
    connection: &mut PgConnection,
    member: &Member,
    before: Option<i64>,
    limit: usize,
) -> Result<(Vec<MigrationImportSummary>, Option<String>), AppError> {
    let fetch_limit = i64::try_from(limit)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("limit overflow".into()))
        })?;
    let rows = sqlx::query_as::<_, ImportSummaryRow>(sqlx::AssertSqlSafe(format!(
        "{IMPORT_SUMMARY_SELECT} AND ($2::bigint IS NULL OR i.id < $2)
         ORDER BY i.id DESC LIMIT $3"
    )))
    .bind(&member.workspace_id)
    .bind(before)
    .bind(fetch_limit)
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut summaries = Vec::with_capacity(rows.len());
    for row in rows {
        summaries.push(row.into_summary()?);
    }
    let next_before = if summaries.len() > limit {
        summaries.truncate(limit);
        summaries.last().map(|item| item.id.clone())
    } else {
        None
    };
    Ok((summaries, next_before))
}

/// Reads one persisted import report scoped strictly to `member.workspace_id`.
/// Another workspace's import returns the exact same `404 not_found` as a missing import.
pub(crate) async fn read_report(
    connection: &mut PgConnection,
    member: &Member,
    import_id: i64,
    already_imported: bool,
    limit: usize,
    after_link_id: Option<i64>,
    after_unresolved_id: Option<i64>,
) -> Result<MigrationReportResponse, AppError> {
    let summary_row = sqlx::query_as::<_, ImportSummaryRow>(sqlx::AssertSqlSafe(format!(
        "{IMPORT_SUMMARY_SELECT} AND i.id = $2"
    )))
    .bind(&member.workspace_id)
    .bind(import_id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;

    let import = summary_row.into_summary()?;
    let fetch_limit = i64::try_from(limit)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("limit overflow".into()))
        })?;

    let link_rows = sqlx::query_as::<_, SourceLinkRow>(
        "SELECT mil.id, sl.source_entity_type, sl.source_id, sl.source_version,
                sl.source_code, sl.source_label, sl.target_entity_type, sl.target_id,
                sl.target_version_or_revision,
                CASE WHEN sl.content_digest IS NULL THEN NULL ELSE 'sha256:' || sl.content_digest END AS content_digest,
                mil.disposition,
                NULLIF(btrim(sl.source_metadata->>'framework'), '') AS framework_key
         FROM migration_import_links mil
         JOIN migration_source_links sl
           ON (sl.workspace_id, sl.id) = (mil.workspace_id, mil.source_link_id)
         WHERE mil.workspace_id = $1 AND mil.import_id = $2
           AND ($3::bigint IS NULL OR mil.id > $3)
         ORDER BY mil.id ASC
         LIMIT $4",
    )
    .bind(&member.workspace_id)
    .bind(import_id)
    .bind(after_link_id)
    .bind(fetch_limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut source_links = Vec::with_capacity(link_rows.len());
    for row in link_rows {
        let disposition = MigrationLinkDisposition::parse(&row.disposition).ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("bad disposition".into()))
        })?;
        source_links.push(MigrationSourceLink {
            id: row.id.to_string(),
            source_entity_type: row.source_entity_type,
            source_id: row.source_id,
            source_version: (!row.source_version.is_empty()).then_some(row.source_version),
            source_code: row.source_code,
            source_label: row.source_label,
            target_entity_type: row.target_entity_type,
            target_id: row.target_id,
            target_version_or_revision: row.target_version_or_revision,
            content_digest: row.content_digest,
            disposition,
            framework_key: row.framework_key,
        });
    }
    let next_after_link_id = if source_links.len() > limit {
        source_links.truncate(limit);
        source_links.last().map(|link| link.id.clone())
    } else {
        None
    };

    let unresolved_rows = sqlx::query_as::<_, UnresolvedItemRow>(
        "SELECT id, source_entity_type, source_id, source_label, category,
                reason_code, detail, governing_date, framework_key
         FROM migration_unresolved_items
         WHERE workspace_id = $1 AND import_id = $2
           AND ($3::bigint IS NULL OR id > $3)
         ORDER BY id ASC
         LIMIT $4",
    )
    .bind(&member.workspace_id)
    .bind(import_id)
    .bind(after_unresolved_id)
    .bind(fetch_limit)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;

    let mut unresolved_items = Vec::with_capacity(unresolved_rows.len());
    for row in unresolved_rows {
        let category = MigrationFindingCategory::parse(&row.category).ok_or_else(|| {
            errors::database_unavailable(sqlx::Error::Protocol("bad category".into()))
        })?;
        unresolved_items.push(MigrationUnresolvedItem {
            id: row.id.to_string(),
            source_entity_type: row.source_entity_type,
            source_id: row.source_id,
            source_label: row.source_label,
            category,
            reason_code: row.reason_code,
            detail: row.detail,
            governing_date: row.governing_date,
            framework_key: row.framework_key,
        });
    }
    let next_after_unresolved_id = if unresolved_items.len() > limit {
        unresolved_items.truncate(limit);
        unresolved_items.last().map(|item| item.id.clone())
    } else {
        None
    };

    Ok(MigrationReportResponse {
        access: member.clone(),
        already_imported,
        import,
        source_links,
        next_after_link_id,
        unresolved_items,
        next_after_unresolved_id,
    })
}

/// Parsed migration archive/snapshot dispatched to the platform-specific planner.
pub(crate) enum ParsedMigrationSource {
    CisoAssistant(Box<ParsedArchive>),
    Drata(Box<ParsedDrataSnapshot>),
}

impl ParsedMigrationSource {
    pub(crate) fn archive_digest(&self) -> &str {
        match self {
            Self::CisoAssistant(archive) => &archive.archive_digest,
            Self::Drata(snapshot) => &snapshot.archive_digest,
        }
    }

    /// Has the operator's malware scanner look at every evidence file of the source. One it does not
    /// find clean refuses the whole import; the entry in Activity names the file. Some are scanned at
    /// the same time, and the first refusal ends the wait for the others.
    pub(crate) async fn check_files(
        &self,
        state: &AppState,
        member: &Member,
    ) -> Result<(), AppError> {
        let files: Vec<(&str, &AttachmentPayload)> = match self {
            Self::CisoAssistant(archive) => archive
                .attachments_by_path
                .values()
                .map(|file| (file.file_name.as_str(), &file.payload))
                .collect(),
            Self::Drata(snapshot) => snapshot
                .bundled_files
                .values()
                .map(|file| (file.file_name.as_str(), &file.payload))
                .collect(),
        };
        stream::iter(files.into_iter().map(Ok))
            .try_for_each_concurrent(FILES_SCANNED_AT_ONCE, async |(name, payload)| {
                if let AttachmentPayload::Bytes(bytes) = payload {
                    malware_scan::check(&state.pool, member, name, bytes).await?;
                }
                Ok(())
            })
            .await
    }

    fn source_workspace_id(&self) -> &str {
        match self {
            Self::CisoAssistant(archive) => &archive.source_workspace_id,
            Self::Drata(snapshot) => &snapshot.source_workspace_id,
        }
    }

    pub(crate) async fn load_workspace_snapshot(
        &self,
        connection: &mut PgConnection,
        member: &Member,
        options: &MigrationOptions,
    ) -> Result<WorkspaceSnapshot, AppError> {
        load_workspace_snapshot_for(
            connection,
            member,
            self.archive_digest(),
            self.source_workspace_id(),
            options,
        )
        .await
    }

    pub(crate) fn plan_with_snapshot(
        &self,
        snapshot: WorkspaceSnapshot,
        member: &Member,
        limits: &DocumentLimits,
        options: &MigrationOptions,
    ) -> Result<MigrationPlan, AppError> {
        match self {
            Self::CisoAssistant(archive) => {
                plan_with_snapshot(snapshot, member, limits, archive, options)
            }
            Self::Drata(parsed) => {
                plan_drata_with_snapshot(&snapshot, member, limits, parsed, options)
            }
        }
    }
}

/// Executes a confirmed migration atomically inside the guarded write transaction.
/// Returns `(200 OK, report)` on exact `requestId` replay or exact archive+window replay, or
/// `(201 Created, report)` for a new persisted import run.
pub(crate) async fn execute_import(
    state: &AppState,
    mut tx: Transaction<'static, Postgres>,
    member: Member,
    limits: &DocumentLimits,
    source: ParsedMigrationSource,
    options: &MigrationOptions,
    request_id: &str,
) -> Result<(StatusCode, MigrationReportResponse), AppError> {
    // Serialize concurrent migrations in the same workspace without blocking unrelated writers.
    access::lock_workspace(&mut tx, &member.workspace_id)
        .await
        .map_err(errors::database_unavailable)?;

    let (period_from, period_until, as_of_on) = options
        .observation_period
        .map(MigrationObservationPeriod::to_columns)
        .unwrap_or((None, None, None));

    // 1. Check HTTP requestId replay first.
    let replay = sqlx::query_as::<_, RequestReplayRow>(
        "SELECT id, source_platform, archive_digest, observation_period_from,
                observation_period_until, observation_as_of_on,
                include_outside_period_evidence, default_classification, default_next_review_on
         FROM migration_imports
         WHERE workspace_id = $1 AND imported_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some(row) = replay {
        let same = row.source_platform == options.source_platform.as_str()
            && row.archive_digest == source.archive_digest()
            && row.observation_period_from == period_from
            && row.observation_period_until == period_until
            && row.observation_as_of_on == as_of_on
            && row.include_outside_period_evidence == options.include_outside_period_evidence
            && row.default_classification == options.default_classification
            && (!options.is_next_review_named
                || row.default_next_review_on == options.default_next_review_on);
        if !same {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let report = read_report(
            &mut tx,
            &member,
            row.id,
            true,
            DEFAULT_REPORT_PAGE_SIZE,
            None,
            None,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, report));
    }

    // 2. Load the live workspace snapshot under the workspace lock, then run CPU-bound planning
    //    and HTML conversion off the async worker thread.
    let snapshot = source
        .load_workspace_snapshot(&mut tx, &member, options)
        .await?;
    let member_for_plan = member.clone();
    let limits_for_plan = limits.clone();
    let options_for_plan = options.clone();
    let plan = tokio::task::spawn_blocking(move || {
        source.plan_with_snapshot(
            snapshot,
            &member_for_plan,
            &limits_for_plan,
            &options_for_plan,
        )
    })
    .await
    .map_err(|_| AppError::internal(ErrorCode::MigrationFailed))??;

    // 3. Exact archive + options idempotency short-circuit: zero writes.
    if let Some(existing_id) = plan.existing_import_id {
        let report = read_report(
            &mut tx,
            &member,
            existing_id,
            true,
            DEFAULT_REPORT_PAGE_SIZE,
            None,
            None,
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((StatusCode::OK, report));
    }

    // 4. Whenever this import touches evidence documents, acquire L2(S, UD) -> L3(S, UD) before
    //    any `access_events` insert in `persist_plan_tx` (canonical lock order in
    //    `evidence_retention::engine`), pre-lock all candidate live reusable versions in UD.0
    //    `(document_id ASC, version ASC)` order (`FOR SHARE`), and write any non-reusable blobs
    //    under L5(S) in ascending digest order before committing Postgres. If DB execution or
    //    commit fails, roll back before discarding unreferenced blobs.
    let mut written_digests: Vec<String> = Vec::new();
    let store_opt = if !plan.evidence_documents.is_empty() {
        crate::evidence_retention::engine::lock_lifecycle_shared(
            &mut tx,
            &member.workspace_id,
            crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments,
        )
        .await
        .map_err(errors::database_unavailable)?;
        crate::evidence_retention::engine::lock_rule_shared(
            &mut tx,
            &member.workspace_id,
            &[crate::evidence_retention::EvidenceRetentionClass::UploadedDocuments],
        )
        .await
        .map_err(errors::database_unavailable)?;

        let mut candidate_doc_ids: Vec<i64> = Vec::new();
        let mut candidate_digests: Vec<String> = Vec::new();
        for doc in &plan.evidence_documents {
            if let Some(doc_id) = doc.existing_document_id {
                for ver in &doc.versions {
                    candidate_doc_ids.push(doc_id);
                    candidate_digests.push(ver.content_digest.clone());
                }
            }
        }
        let mut live_reusable: HashMap<(i64, String), i32> = HashMap::new();
        if !candidate_doc_ids.is_empty() {
            let rows = sqlx::query_as::<_, (i64, String, i32)>(
                "SELECT document_id, content_digest, version
                 FROM evidence_document_versions
                 WHERE workspace_id = $1
                   AND (document_id, content_digest)
                       IN (SELECT * FROM unnest($2::bigint[], $3::text[]))
                   AND tombstoned_at IS NULL
                 ORDER BY document_id ASC, version ASC
                 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(&candidate_doc_ids)
            .bind(&candidate_digests)
            .fetch_all(&mut *tx)
            .await
            .map_err(errors::database_unavailable)?;
            for (doc_id, digest, version) in rows {
                live_reusable.entry((doc_id, digest)).or_insert(version);
            }
        }

        let mut blobs_to_write: BTreeMap<String, &[u8]> = BTreeMap::new();
        for doc in &plan.evidence_documents {
            for ver in &doc.versions {
                let reusable = doc.existing_document_id.is_some_and(|doc_id| {
                    live_reusable.contains_key(&(doc_id, ver.content_digest.clone()))
                });
                if !reusable {
                    blobs_to_write
                        .entry(ver.content_digest.clone())
                        .or_insert(ver.bytes.as_slice());
                }
            }
        }

        if !blobs_to_write.is_empty() {
            let store = evidence_documents::storage(state)?;
            for digest in blobs_to_write.keys() {
                if let Err(failure) =
                    evidence_documents::lock_evidence_object_shared(&mut tx, digest).await
                {
                    let _ = tx.rollback().await;
                    return Err(failure);
                }
            }
            for (expected_digest, bytes) in blobs_to_write {
                let stored = match store.write(bytes.to_vec()).await {
                    Ok(stored) => stored,
                    Err(_) => {
                        tracing::error!("Migrated evidence document bytes could not be stored");
                        let _ = tx.rollback().await;
                        for digest in &written_digests {
                            evidence_documents::discard_unreferenced_object(
                                &state.pool,
                                store,
                                digest,
                            )
                            .await;
                        }
                        return Err(AppError::internal(ErrorCode::DocumentUnavailable));
                    }
                };
                if stored != expected_digest {
                    let _ = tx.rollback().await;
                    for digest in &written_digests {
                        evidence_documents::discard_unreferenced_object(&state.pool, store, digest)
                            .await;
                    }
                    return Err(AppError::internal(ErrorCode::DocumentUnavailable));
                }
                written_digests.push(expected_digest);
            }
            Some(store)
        } else {
            None
        }
    } else {
        None
    };

    let outcome = persist_plan_tx(&mut tx, &member, &plan, options, request_id).await;
    let import_id = match outcome {
        Ok(id) => id,
        Err(failure) => {
            let _ = tx.rollback().await;
            if let Some(store) = store_opt {
                for digest in &written_digests {
                    evidence_documents::discard_unreferenced_object(&state.pool, store, digest)
                        .await;
                }
            }
            return Err(failure);
        }
    };

    let report = match read_report(
        &mut tx,
        &member,
        import_id,
        false,
        DEFAULT_REPORT_PAGE_SIZE,
        None,
        None,
    )
    .await
    {
        Ok(report) => report,
        Err(failure) => {
            let _ = tx.rollback().await;
            if let Some(store) = store_opt {
                for digest in &written_digests {
                    evidence_documents::discard_unreferenced_object(&state.pool, store, digest)
                        .await;
                }
            }
            return Err(failure);
        }
    };

    if let Err(error) = tx.commit().await {
        if let Some(store) = store_opt {
            for digest in &written_digests {
                evidence_documents::discard_unreferenced_object(&state.pool, store, digest).await;
            }
        }
        return Err(errors::database_unavailable(error));
    }

    Ok((StatusCode::CREATED, report))
}

async fn persist_plan_tx(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    plan: &MigrationPlan,
    options: &MigrationOptions,
    request_id: &str,
) -> Result<i64, AppError> {
    let overflow =
        || errors::database_unavailable(sqlx::Error::Protocol("migration count overflow".into()));
    let (period_from, period_until, as_of_on) = options
        .observation_period
        .map(MigrationObservationPeriod::to_columns)
        .unwrap_or((None, None, None));

    let mut actual_counts = MigrationCounts {
        missing_links: plan.counts.missing_links,
        unsupported_items: plan.counts.unsupported_items,
        outside_period_evidence: plan.counts.outside_period_evidence,
        provenance_only_items: plan.counts.provenance_only_items,
        ..MigrationCounts::default()
    };

    let import_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO migration_imports (
             workspace_id, source_platform, source_workspace_id, source_workspace_name,
             archive_file_name, archive_digest, observation_period_from, observation_period_until,
             observation_as_of_on, include_outside_period_evidence, default_classification,
             default_next_review_on, status, summary_counts, imported_by_member_id, request_id
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(options.source_platform.as_str())
    .bind(&plan.source_workspace_id)
    .bind(&plan.source_workspace_name)
    .bind(&options.archive_file_name)
    .bind(&plan.archive_digest)
    .bind(period_from)
    .bind(period_until)
    .bind(as_of_on)
    .bind(options.include_outside_period_evidence)
    .bind(options.default_classification)
    .bind(options.default_next_review_on)
    .bind(MigrationImportStatus::Completed.as_str())
    .bind(DbJson(&plan.counts))
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    let link_ctx = LinkContext {
        source_platform: options.source_platform.as_str(),
        source_workspace_id: &plan.source_workspace_id,
        import_id,
    };

    // 1. Controls (`program_controls` with `external_code`).
    let mut control_targets: HashMap<String, (i64, i32)> = HashMap::new();
    for (idx, ctrl) in plan.controls.iter().enumerate() {
        let (control_id, control_revision, disposition) = if let Some(existing_id) =
            ctrl.existing_control_id
        {
            let rev = sqlx::query_scalar::<_, i32>(
                "SELECT COALESCE(max(revision), 1) FROM program_control_revisions
                     WHERE workspace_id = $1 AND control_id = $2",
            )
            .bind(&member.workspace_id)
            .bind(existing_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            checked_inc(&mut actual_counts.controls_reused).map_err(|()| overflow())?;
            (existing_id, rev, MigrationLinkDisposition::Reused)
        } else {
            let applicability = if ctrl.excluded {
                "excluded"
            } else {
                "applicable"
            };
            let ctrl_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:control:{idx}");
            let new_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO program_controls (
                         workspace_id, title, objective, scope, owner_member_id,
                         applicability, applicability_rationale, next_review_on,
                         created_by_member_id, request_id, external_code
                     )
                     VALUES ($1,$2,$3,$4,$5,$6::control_applicability,$7,$8,$9,$10,$11)
                     RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(&ctrl.title)
            .bind(&ctrl.objective)
            .bind(&ctrl.scope)
            .bind(&ctrl.owner_member_id)
            .bind(applicability)
            .bind(&ctrl.applicability_rationale)
            .bind(ctrl.next_review_on)
            .bind(&member.member_id)
            .bind(&ctrl_req_id)
            .bind(&ctrl.external_code)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind, control_id, control_revision)
                     VALUES ($1,$2,'control_created',$3,1)",
                )
                .bind(&member.workspace_id)
                .bind(&member.member_id)
                .bind(new_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_unavailable)?;

            checked_inc(&mut actual_counts.controls_created).map_err(|()| overflow())?;
            (new_id, 1, MigrationLinkDisposition::Created)
        };

        control_targets.insert(ctrl.source_id.clone(), (control_id, control_revision));
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "control",
                source_id: &ctrl.source_id,
                source_version: "",
                source_code: ctrl.external_code.as_deref(),
                source_label: &ctrl.title,
                target_entity_type: "program_control",
                target_id: &control_id.to_string(),
                target_version_or_revision: Some(&control_revision.to_string()),
                content_digest: None,
                source_metadata: &ctrl.source_metadata,
                disposition,
            },
        )
        .await?;
    }

    // 2. Evidence documents and content-digest deduplicated versions.
    let mut document_targets: HashMap<String, i64> = HashMap::new();
    let mut version_by_doc_digest: HashMap<(String, String), i32> = HashMap::new();

    for (doc_idx, doc) in plan.evidence_documents.iter().enumerate() {
        let (doc_id, doc_disposition) = if let Some(existing_id) = doc.existing_document_id {
            checked_inc(&mut actual_counts.evidence_documents_reused).map_err(|()| overflow())?;
            (existing_id, MigrationLinkDisposition::Reused)
        } else {
            let doc_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:doc:{doc_idx}");
            let new_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO evidence_documents (
                     workspace_id, title, classification, owner_member_id,
                     created_by_member_id, request_id
                 )
                 VALUES ($1,$2,$3,$4,$5,$6)
                 RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(&doc.title)
            .bind(doc.classification)
            .bind(&doc.owner_member_id)
            .bind(&member.member_id)
            .bind(&doc_req_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            checked_inc(&mut actual_counts.evidence_documents_created).map_err(|()| overflow())?;
            (new_id, MigrationLinkDisposition::Created)
        };

        document_targets.insert(doc.source_id.clone(), doc_id);
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "evidence_document",
                source_id: &doc.source_id,
                source_version: "",
                source_code: None,
                source_label: &doc.title,
                target_entity_type: "evidence_document",
                target_id: &doc_id.to_string(),
                target_version_or_revision: None,
                content_digest: None,
                source_metadata: &doc.source_metadata,
                disposition: doc_disposition,
            },
        )
        .await?;

        for (ver_idx, ver) in doc.versions.iter().enumerate() {
            // Content-digest deduplication: reuse only a live (non-tombstoned) version matching
            // this SHA-256 on this document, locked FOR SHARE (already pre-locked in UD.0 order).
            let existing_ver = sqlx::query_scalar::<_, i32>(
                "SELECT version FROM evidence_document_versions
                 WHERE workspace_id = $1 AND document_id = $2 AND content_digest = $3
                   AND tombstoned_at IS NULL
                 ORDER BY version ASC LIMIT 1
                 FOR SHARE",
            )
            .bind(&member.workspace_id)
            .bind(doc_id)
            .bind(&ver.content_digest)
            .fetch_optional(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            let (stored_version, ver_disposition) = if let Some(version) = existing_ver {
                checked_inc(&mut actual_counts.evidence_versions_reused)
                    .map_err(|()| overflow())?;
                (version, MigrationLinkDisposition::Reused)
            } else {
                let next_version = sqlx::query_scalar::<_, i32>(
                    "SELECT COALESCE(max(version), 0) + 1 FROM evidence_document_versions
                     WHERE workspace_id = $1 AND document_id = $2",
                )
                .bind(&member.workspace_id)
                .bind(doc_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(errors::database_unavailable)?;
                let size_bytes = i64::try_from(ver.bytes.len()).map_err(|_| overflow())?;
                let ver_req_id =
                    format!("{MIGRATION_REQUEST_PREFIX}{import_id}:ev:{doc_idx}:{ver_idx}");
                sqlx::query(
                    "INSERT INTO evidence_document_versions (
                         workspace_id, document_id, version, content_digest, size_bytes,
                         content_type, file_name, uploaded_by_member_id, request_id
                     )
                     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
                )
                .bind(&member.workspace_id)
                .bind(doc_id)
                .bind(next_version)
                .bind(&ver.content_digest)
                .bind(size_bytes)
                .bind(&ver.content_type)
                .bind(&ver.file_name)
                .bind(&member.member_id)
                .bind(&ver_req_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_unavailable)?;

                sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind, document_id, document_version)
                     VALUES ($1,$2,'document_uploaded',$3,$4)",
                )
                .bind(&member.workspace_id)
                .bind(&member.member_id)
                .bind(doc_id)
                .bind(next_version)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_unavailable)?;

                checked_inc(&mut actual_counts.evidence_versions_created)
                    .map_err(|()| overflow())?;
                (next_version, MigrationLinkDisposition::Created)
            };

            version_by_doc_digest.insert(
                (doc.source_id.clone(), ver.content_digest.clone()),
                stored_version,
            );
            record_source_link(
                tx,
                member,
                &link_ctx,
                NewSourceLink {
                    source_entity_type: "evidence_version",
                    source_id: &ver.revision_source_id,
                    source_version: &ver.source_version,
                    source_code: None,
                    source_label: &ver.file_name,
                    target_entity_type: "evidence_document_version",
                    target_id: &doc_id.to_string(),
                    target_version_or_revision: Some(&stored_version.to_string()),
                    content_digest: Some(&ver.content_digest),
                    source_metadata: &ver.source_metadata,
                    disposition: ver_disposition,
                },
            )
            .await?;
        }
    }

    // 3. Control-document pins (content-digest + date deduplicated).
    for (pin_idx, pin) in plan.pins.iter().enumerate() {
        let Some(&(control_id, control_revision)) = control_targets.get(&pin.control_source_id)
        else {
            continue;
        };
        let Some(&doc_id) = document_targets.get(&pin.evidence_source_id) else {
            continue;
        };
        let Some(&doc_version) = version_by_doc_digest
            .get(&(pin.evidence_source_id.clone(), pin.content_digest.clone()))
        else {
            continue;
        };

        let existing_pin = sqlx::query_scalar::<_, i64>(
            "SELECT p.id FROM control_document_pins p
             JOIN evidence_document_versions v
               ON (v.workspace_id, v.document_id, v.version)
                = (p.workspace_id, p.document_id, p.document_version)
             WHERE p.workspace_id = $1 AND p.control_id = $2 AND p.document_id = $3
               AND p.content_digest = $4 AND p.evidence_on = $5 AND p.removed_at IS NULL
               AND v.tombstoned_at IS NULL
             ORDER BY p.id ASC LIMIT 1",
        )
        .bind(&member.workspace_id)
        .bind(control_id)
        .bind(doc_id)
        .bind(&pin.content_digest)
        .bind(pin.evidence_on)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

        let (pin_id, pin_disposition) = if let Some(existing_id) = existing_pin {
            checked_inc(&mut actual_counts.control_document_pins_reused)
                .map_err(|()| overflow())?;
            (existing_id, MigrationLinkDisposition::Reused)
        } else {
            let pin_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:pin:{pin_idx}");
            let new_pin_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO control_document_pins (
                     workspace_id, control_id, control_revision, document_id,
                     document_version, content_digest, evidence_on,
                     pinned_by_member_id, request_id
                 )
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
                 RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(control_id)
            .bind(control_revision)
            .bind(doc_id)
            .bind(doc_version)
            .bind(&pin.content_digest)
            .bind(pin.evidence_on)
            .bind(&member.member_id)
            .bind(&pin_req_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            sqlx::query(
                "INSERT INTO access_events (workspace_id, member_id, kind, control_id, control_revision)
                 VALUES ($1,$2,'control_evidence_attached',$3,$4)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(control_id)
            .bind(control_revision)
            .execute(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            checked_inc(&mut actual_counts.control_document_pins_created)
                .map_err(|()| overflow())?;
            (new_pin_id, MigrationLinkDisposition::Created)
        };

        let pin_meta = json!({
            "controlId": control_id.to_string(),
            "documentId": doc_id.to_string(),
            "documentVersion": doc_version,
            "evidenceOn": pin.evidence_on.to_string(),
        });
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "control_document_pin",
                source_id: &pin.source_id,
                source_version: "",
                source_code: None,
                source_label: &pin.label,
                target_entity_type: "control_document_pin",
                target_id: &pin_id.to_string(),
                target_version_or_revision: Some(&doc_version.to_string()),
                content_digest: Some(&pin.content_digest),
                source_metadata: &pin_meta,
                disposition: pin_disposition,
            },
        )
        .await?;
    }

    // 4. Plain-text policies (imported strictly as drafts; never auto-approved or auto-published).
    let mut policy_targets: HashMap<String, (i64, i32)> = HashMap::new();
    for (pol_idx, policy) in plan.policies.iter().enumerate() {
        let (policy_id, policy_revision, disposition) = if let Some(existing_id) =
            policy.existing_policy_id
        {
            let rev = sqlx::query_scalar::<_, i32>(
                "SELECT COALESCE(max(revision), 1) FROM program_policy_revisions
                     WHERE workspace_id = $1 AND policy_id = $2",
            )
            .bind(&member.workspace_id)
            .bind(existing_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            checked_inc(&mut actual_counts.policies_reused).map_err(|()| overflow())?;
            (existing_id, rev, MigrationLinkDisposition::Reused)
        } else {
            let pol_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:policy:{pol_idx}");
            let new_policy_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO program_policies (
                         workspace_id, created_by_member_id, owner_member_id, request_id
                     )
                     VALUES ($1,$2,$3,$4)
                     RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(&policy.owner_member_id)
            .bind(&pol_req_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            // Migration 0040 enforces `CHECK ((revision = 1) = (request_id IS NULL))`.
            sqlx::query(
                "INSERT INTO program_policy_revisions (
                         workspace_id, policy_id, revision, title, content,
                         created_by_member_id, request_id
                     )
                     VALUES ($1,$2,1,$3,$4,$5,NULL)",
            )
            .bind(&member.workspace_id)
            .bind(new_policy_id)
            .bind(&policy.title)
            .bind(&policy.content)
            .bind(&member.member_id)
            .execute(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            sqlx::query(
                    "INSERT INTO access_events (workspace_id, member_id, kind, policy_id, policy_revision)
                     VALUES ($1,$2,'policy_revision_recorded',$3,1)",
                )
                .bind(&member.workspace_id)
                .bind(&member.member_id)
                .bind(new_policy_id)
                .execute(&mut **tx)
                .await
                .map_err(errors::database_unavailable)?;

            checked_inc(&mut actual_counts.policies_created).map_err(|()| overflow())?;
            (new_policy_id, 1, MigrationLinkDisposition::Created)
        };

        policy_targets.insert(policy.source_id.clone(), (policy_id, policy_revision));
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "policy",
                source_id: &policy.source_id,
                source_version: "",
                source_code: None,
                source_label: &policy.title,
                target_entity_type: "program_policy",
                target_id: &policy_id.to_string(),
                target_version_or_revision: Some(&policy_revision.to_string()),
                content_digest: Some(&policy.content_digest),
                source_metadata: &json!({
                    "sourceVersion": policy.source_version,
                    "source": policy.source_metadata,
                }),
                disposition,
            },
        )
        .await?;
    }

    // 5. Framework requirement mappings (auto-recording/activating matched shipped packs).
    let mut resolved_pack_ids: HashMap<PackKey, i64> = HashMap::new();
    for (pack_idx, mapping) in plan.requirement_mappings.iter().enumerate() {
        if resolved_pack_ids.contains_key(&mapping.pack) {
            continue;
        }
        let pack_id = match mapping.pack.origin {
            PackOriginKey::Shipped => {
                let pack_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:pack:{pack_idx}");
                packs::ensure_shipped_pack_active(
                    tx,
                    member,
                    &mapping.pack.framework,
                    &mapping.pack.edition,
                    &pack_req_id,
                )
                .await?
            }
            PackOriginKey::Custom => sqlx::query_scalar::<_, i64>(
                "SELECT id FROM framework_packs
                     WHERE workspace_id = $1 AND origin = $2 AND framework = $3 AND edition = $4",
            )
            .bind(&member.workspace_id)
            .bind(Origin::Custom)
            .bind(&mapping.pack.framework)
            .bind(&mapping.pack.edition)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?,
        };
        resolved_pack_ids.insert(mapping.pack.clone(), pack_id);
    }

    for (map_idx, mapping) in plan.requirement_mappings.iter().enumerate() {
        let Some(&(control_id, control_revision)) = control_targets.get(&mapping.control_source_id)
        else {
            continue;
        };
        let Some(&pack_id) = resolved_pack_ids.get(&mapping.pack) else {
            continue;
        };
        let Some(requirement_id) = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM framework_pack_requirements
             WHERE workspace_id = $1 AND pack_id = $2 AND identifier = $3",
        )
        .bind(&member.workspace_id)
        .bind(pack_id)
        .bind(&mapping.identifier)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?
        else {
            continue;
        };

        let existing_mapping = sqlx::query_as::<_, (i64, bool)>(
            "SELECT id, unmapped_at IS NOT NULL FROM framework_requirement_mappings
             WHERE workspace_id = $1 AND requirement_id = $2 AND control_id = $3",
        )
        .bind(&member.workspace_id)
        .bind(requirement_id)
        .bind(control_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

        let (mapping_id, disposition) = if let Some((existing_id, false)) = existing_mapping {
            checked_inc(&mut actual_counts.requirement_mappings_reused).map_err(|()| overflow())?;
            (existing_id, MigrationLinkDisposition::Reused)
        } else if let Some((existing_id, true)) = existing_mapping {
            sqlx::query(
                "UPDATE framework_requirement_mappings
                 SET unmapped_at = NULL, unmapped_by_member_id = NULL
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&member.workspace_id)
            .bind(existing_id)
            .execute(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            checked_inc(&mut actual_counts.requirement_mappings_created)
                .map_err(|()| overflow())?;
            (existing_id, MigrationLinkDisposition::Created)
        } else {
            let map_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:reqmap:{map_idx}");
            let new_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO framework_requirement_mappings (
                     workspace_id, requirement_id, control_id, control_revision,
                     mapped_by_member_id, request_id
                 )
                 VALUES ($1,$2,$3,$4,$5,$6)
                 RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(requirement_id)
            .bind(control_id)
            .bind(control_revision)
            .bind(&member.member_id)
            .bind(&map_req_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            checked_inc(&mut actual_counts.requirement_mappings_created)
                .map_err(|()| overflow())?;
            (new_id, MigrationLinkDisposition::Created)
        };

        let map_meta = json!({
            "framework": mapping.pack.framework,
            "edition": mapping.pack.edition,
            "identifier": mapping.identifier,
            "controlId": control_id.to_string(),
        });
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "requirement_mapping",
                source_id: &mapping.source_id,
                source_version: "",
                source_code: Some(&mapping.identifier),
                source_label: &mapping.label,
                target_entity_type: "framework_requirement_mapping",
                target_id: &mapping_id.to_string(),
                target_version_or_revision: Some(&control_revision.to_string()),
                content_digest: None,
                source_metadata: &map_meta,
                disposition,
            },
        )
        .await?;
    }

    // 6. Policy <-> control links.
    for (link_idx, link) in plan.policy_control_links.iter().enumerate() {
        let Some(&(policy_id, policy_revision)) = policy_targets.get(&link.policy_source_id) else {
            continue;
        };
        let Some(&(control_id, control_revision)) = control_targets.get(&link.control_source_id)
        else {
            continue;
        };

        let existing_link = sqlx::query_scalar::<_, i64>(
            "SELECT id FROM program_policy_control_links
             WHERE workspace_id = $1 AND policy_id = $2 AND control_id = $3 AND unlinked_at IS NULL",
        )
        .bind(&member.workspace_id)
        .bind(policy_id)
        .bind(control_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;

        let (link_id, disposition) = if let Some(existing_id) = existing_link {
            checked_inc(&mut actual_counts.policy_control_links_reused).map_err(|()| overflow())?;
            (existing_id, MigrationLinkDisposition::Reused)
        } else {
            let link_req_id = format!("{MIGRATION_REQUEST_PREFIX}{import_id}:pollink:{link_idx}");
            let new_id = sqlx::query_scalar::<_, i64>(
                "INSERT INTO program_policy_control_links (
                     workspace_id, policy_id, control_id, policy_revision,
                     control_revision, linked_by_member_id, request_id
                 )
                 VALUES ($1,$2,$3,$4,$5,$6,$7)
                 RETURNING id",
            )
            .bind(&member.workspace_id)
            .bind(policy_id)
            .bind(control_id)
            .bind(policy_revision)
            .bind(control_revision)
            .bind(&member.member_id)
            .bind(&link_req_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            sqlx::query(
                "INSERT INTO access_events (
                     workspace_id, member_id, kind, policy_id, policy_revision,
                     control_id, control_revision
                 )
                 VALUES ($1,$2,'policy_control_linked',$3,$4,$5,$6)",
            )
            .bind(&member.workspace_id)
            .bind(&member.member_id)
            .bind(policy_id)
            .bind(policy_revision)
            .bind(control_id)
            .bind(control_revision)
            .execute(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;

            checked_inc(&mut actual_counts.policy_control_links_created)
                .map_err(|()| overflow())?;
            (new_id, MigrationLinkDisposition::Created)
        };

        let link_meta = json!({
            "policyId": policy_id.to_string(),
            "controlId": control_id.to_string(),
        });
        record_source_link(
            tx,
            member,
            &link_ctx,
            NewSourceLink {
                source_entity_type: "policy_control_link",
                source_id: &link.source_id,
                source_version: "",
                source_code: None,
                source_label: &link.label,
                target_entity_type: "program_policy_control_link",
                target_id: &link_id.to_string(),
                target_version_or_revision: Some(&policy_revision.to_string()),
                content_digest: None,
                source_metadata: &link_meta,
                disposition,
            },
        )
        .await?;
    }

    // 7. Persist every unresolved, outside-period, and no-inferred-pass finding.
    for finding in plan.all_unresolved_findings() {
        let entity_type = clamp_non_empty(&finding.source_entity_type, 128, "unknown");
        let source_id = clamp_non_empty(&finding.source_id, SOURCE_ID_MAX, "unknown");
        let source_label = clamp_non_empty(&finding.source_label, SOURCE_ID_MAX, "unknown");
        let reason_code = clamp_non_empty(&finding.reason_code, 128, "unresolved");
        let detail = clamp_non_empty(&finding.detail, TEXT_MAX, "Unresolved item.");
        let framework_key = finding
            .framework_key
            .as_deref()
            .map(sanitize_single_line)
            .filter(|key| !key.is_empty())
            .map(|key| truncate_chars(&key, 128));
        sqlx::query(
            "INSERT INTO migration_unresolved_items (
                 workspace_id, import_id, source_entity_type, source_id, source_label,
                 category, reason_code, detail, governing_date, framework_key
             )
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
        )
        .bind(&member.workspace_id)
        .bind(import_id)
        .bind(&entity_type)
        .bind(&source_id)
        .bind(&source_label)
        .bind(finding.category.as_str())
        .bind(&reason_code)
        .bind(&detail)
        .bind(finding.governing_date)
        .bind(&framework_key)
        .execute(&mut **tx)
        .await
        .map_err(errors::database_unavailable)?;
    }

    // 8. Record verified final counts on the import ledger row.
    sqlx::query(
        "UPDATE migration_imports SET summary_counts = $3 WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(import_id)
    .bind(DbJson(&actual_counts))
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(import_id)
}

struct LinkContext<'a> {
    source_platform: &'a str,
    source_workspace_id: &'a str,
    import_id: i64,
}

struct NewSourceLink<'a> {
    source_entity_type: &'a str,
    source_id: &'a str,
    source_version: &'a str,
    source_code: Option<&'a str>,
    source_label: &'a str,
    target_entity_type: &'a str,
    target_id: &'a str,
    target_version_or_revision: Option<&'a str>,
    content_digest: Option<&'a str>,
    source_metadata: &'a Value,
    disposition: MigrationLinkDisposition,
}

async fn record_source_link(
    tx: &mut Transaction<'static, Postgres>,
    member: &Member,
    ctx: &LinkContext<'_>,
    link: NewSourceLink<'_>,
) -> Result<(), AppError> {
    let source_id = clamp_non_empty(link.source_id, SOURCE_ID_MAX, "unknown");
    let source_version = truncate_chars(&sanitize_single_line(link.source_version), 128);
    let source_code = link
        .source_code
        .map(sanitize_single_line)
        .filter(|code| !code.is_empty())
        .map(|code| truncate_chars(&code, EXTERNAL_CODE_MAX));
    let source_label = clamp_non_empty(link.source_label, SOURCE_ID_MAX, "unknown");
    let source_metadata = sanitize_json_value(link.source_metadata.clone(), false);
    let source_link_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO migration_source_links (
             workspace_id, source_platform, source_workspace_id, source_entity_type,
             source_id, source_version, source_code, source_label,
             target_entity_type, target_id, target_version_or_revision,
             content_digest, first_import_id, last_import_id, source_metadata
         )
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13,$14)
         ON CONFLICT (
             workspace_id, source_platform, source_workspace_id,
             source_entity_type, source_id, source_version
         )
         DO UPDATE SET
             source_label = EXCLUDED.source_label,
             source_code = COALESCE(EXCLUDED.source_code, migration_source_links.source_code),
             last_import_id = EXCLUDED.last_import_id,
             source_metadata = EXCLUDED.source_metadata
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(ctx.source_platform)
    .bind(ctx.source_workspace_id)
    .bind(link.source_entity_type)
    .bind(&source_id)
    .bind(&source_version)
    .bind(&source_code)
    .bind(&source_label)
    .bind(link.target_entity_type)
    .bind(link.target_id)
    .bind(link.target_version_or_revision)
    .bind(link.content_digest)
    .bind(ctx.import_id)
    .bind(DbJson(&source_metadata))
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    sqlx::query(
        "INSERT INTO migration_import_links (workspace_id, import_id, source_link_id, disposition)
         VALUES ($1,$2,$3,$4)
         ON CONFLICT (workspace_id, import_id, source_link_id) DO NOTHING",
    )
    .bind(&member.workspace_id)
    .bind(ctx.import_id)
    .bind(source_link_id)
    .bind(link.disposition.as_str())
    .execute(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?;

    Ok(())
}

fn clamp_non_empty(value: &str, max_chars: usize, fallback: &str) -> String {
    let clean = sanitize_single_line(value);
    if clean.is_empty() {
        fallback.to_owned()
    } else {
        truncate_chars(&clean, max_chars)
    }
}
