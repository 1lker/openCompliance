//! Vulnerability register (IAN-121): records findings from scanners, penetration tests, and manual
//! entry with immutable policy-derived due dates, permanent on-time/late closure tracking,
//! dual-control acceptance with automatic return to open on expiry, two-person false-positive
//! confirmation, reviewer scoping, and idempotent CSV import.

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use sqlx::PgConnection;

use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    errors::{self, conflict, invalid, invalid_code},
    evidence_documents::names_as_seen_by,
    notices::{self, Change},
    people,
    route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM},
    valid_id,
    validation::positive_id,
};

pub mod bulk;
pub mod closure;
pub mod constants;
pub mod exploited;
pub mod export;
pub mod import;
pub mod likelihood;
pub mod policy;
pub mod store;
pub mod types;

pub use constants::BODY_LIMIT;
pub use exploited::{ExploitedList, KnownExploited};
pub use likelihood::{ExploitLikelihood, LikelihoodList};
pub use types::{
    AcceptanceDecision, AcceptanceDecisionKind, AcceptanceState, ApplyVulnerabilityImport,
    ChangeVulnerabilityOwner, ClosedTimeliness, CreateVulnerability, DecideFalsePositive,
    DecideVulnerabilityAcceptance, EditableVulnerabilityStatus, FalsePositiveDecision,
    FalsePositiveDecisionKind, FalsePositiveProposal, FalsePositiveState, FixVulnerability,
    ImportRowAction, PreviewVulnerabilityImport, ProposeFalsePositive,
    ProposeVulnerabilityAcceptance, ReopenVulnerability, SelectVulnerabilityForEngagement,
    SeverityScale, UpdateVulnerability, UpdateVulnerabilityPolicy, Vulnerability,
    VulnerabilityAcceptance, VulnerabilityDetail, VulnerabilityHistoryEntry,
    VulnerabilityHistoryPage, VulnerabilityHistoryQuery, VulnerabilityImportApplySummary,
    VulnerabilityImportMissingItem, VulnerabilityImportPreview, VulnerabilityImportPreviewRow,
    VulnerabilityImportPreviewSummary, VulnerabilityImportResult, VulnerabilityImportSource,
    VulnerabilityListQuery, VulnerabilityPage, VulnerabilityPolicy, VulnerabilityPolicyResponse,
    VulnerabilityResponse, VulnerabilityReviewerSelection, VulnerabilityScopeKind,
    VulnerabilityScopeRef, VulnerabilitySeverity, VulnerabilitySort, VulnerabilitySource,
    VulnerabilityStatus, VulnerabilitySummary, VulnerabilityTimeliness,
};

use closure::require_version_read;
use constants::PAGE_SIZE;
use exploited::{HAS_LIST_SQL, LISTED_ON_SQL};
use policy::effective_policy;
use store::{
    EFFECTIVE_STATUS_SQL, Reader, VulnerabilityRow, bind_session, check_history_replay,
    due_soon_days, load_detail, load_history_page, load_vulnerability, lock_vulnerability,
    materialize_expired_acceptance_if_needed, max_found_day, record_event, record_history,
    request_digest, require_active_scope_entry, require_readable_vulnerability, timeliness_sql,
    today_utc, vulnerability_fields, vulnerability_reader,
};
use types::{
    compute_due_date, format_human_date, normalize_cvss_score, normalize_cvss_vector,
    normalize_description, normalize_external_key, normalize_references, normalize_scanner_name,
    normalize_title, valid_day,
};

#[utoipa::path(
    get, path = "/api/vulnerabilities", operation_id = "listVulnerabilities",
    params(VulnerabilityListQuery),
    responses(
        (status = 200, description = "Up to 30 vulnerabilities visible to this member, ordered by sort (newest first by default), with summary counts", body = VulnerabilityPage),
        (status = 400, description = "Invalid cursor, filter, date range, sort or page", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 500, description = "Vulnerabilities could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    query: Result<Query<VulnerabilityListQuery>, QueryRejection>,
) -> Result<Json<VulnerabilityPage>, AppError> {
    let (mut tx, member, reader) = vulnerability_reader(&state, &headers).await?;
    let Query(query) = query.map_err(|_| invalid())?;
    let due_soon = due_soon_days(window);
    let page = read_page(&mut tx, member, reader, query, due_soon, PAGE_SIZE).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(page))
}

/// The list under `query`, `page_size` vulnerabilities at a time, as `reader` may see it.
async fn read_page(
    tx: &mut PgConnection,
    member: Member,
    reader: Reader,
    query: VulnerabilityListQuery,
    due_soon: Option<i32>,
    page_size: usize,
) -> Result<VulnerabilityPage, AppError> {
    let filters = query.normalize()?;
    let fields = vulnerability_fields("$13", reader, "$2");
    let timeliness = timeliness_sql("$13");
    let visible = reader.visible_sql("$2");

    let rows = sqlx::query_as::<_, VulnerabilityRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {fields}
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND {visible}
           AND ($3::bigint IS NULL OR v.id < $3)
           AND ($4::text IS NULL OR (
                strpos(lower(v.title), lower($4)) > 0
                OR strpos(lower(v.description), lower($4)) > 0
                OR (v.external_key IS NOT NULL AND strpos(lower(v.external_key), lower($4)) > 0)
                OR (v.scanner_name IS NOT NULL AND strpos(lower(v.scanner_name), lower($4)) > 0)
                OR strpos(lower(v.references_json::text), lower($4)) > 0
           ))
           AND ($5::text IS NULL OR ({EFFECTIVE_STATUS_SQL}) = $5)
           AND ($6::text IS NULL OR v.severity = $6)
           AND ($7::text IS NULL OR v.source = $7)
           AND ($8::text IS NULL OR ({timeliness}) = $8)
           AND ($9::bigint IS NULL OR v.affected_scope_id = $9)
           AND ($10::text IS NULL OR v.owner_member_id = $10)
           AND ($11::date IS NULL OR v.found_at >= $11)
           AND ($12::date IS NULL OR v.found_at <= $12)
           AND ($16::boolean IS NULL OR ({HAS_LIST_SQL} AND cardinality(v.cve_ids) > 0 AND ({LISTED_ON_SQL} IS NOT NULL) = $16))
         ORDER BY {order}
         LIMIT $14 OFFSET $15",
        order = filters.sort.order_sql(),
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(filters.before)
    .bind(filters.q.as_deref())
    .bind(filters.status.map(VulnerabilityStatus::as_str))
    .bind(filters.severity.map(VulnerabilitySeverity::as_str))
    .bind(filters.source.map(VulnerabilitySource::as_str))
    .bind(filters.timeliness.map(VulnerabilityTimeliness::as_str))
    .bind(filters.scope_id)
    .bind(filters.owner_member_id.as_deref())
    .bind(filters.found_from)
    .bind(filters.found_to)
    .bind(due_soon)
    .bind((page_size + 1) as i64)
    .bind(filters.offset)
    .bind(filters.exploited)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let mut vulnerabilities = Vec::with_capacity(rows.len());
    for row in rows {
        vulnerabilities.push(row.into_vulnerability(reader)?);
    }
    let has_more = vulnerabilities.len() > page_size;
    if has_more {
        vulnerabilities.truncate(page_size);
    }
    let next_before = (has_more && filters.sort == VulnerabilitySort::Newest)
        .then(|| vulnerabilities.last().map(|item| item.id.clone()))
        .flatten();

    // Summary reflects the reader's visible register within the active period filter.
    let summary_timeliness = timeliness_sql("$5");
    let summary = sqlx::query_as::<_, VulnerabilitySummary>(sqlx::AssertSqlSafe(format!(
        "SELECT
            COUNT(*)::bigint AS total,
            COUNT(*) FILTER (WHERE ({EFFECTIVE_STATUS_SQL}) = 'open')::bigint AS open,
            COUNT(*) FILTER (WHERE ({EFFECTIVE_STATUS_SQL}) = 'in_progress')::bigint AS in_progress,
            COUNT(*) FILTER (WHERE ({summary_timeliness}) = 'open_past_due')::bigint AS open_past_due,
            COUNT(*) FILTER (WHERE ({summary_timeliness}) = 'on_time')::bigint AS fixed_on_time,
            COUNT(*) FILTER (WHERE ({summary_timeliness}) = 'late')::bigint AS fixed_late,
            COUNT(*) FILTER (WHERE ({EFFECTIVE_STATUS_SQL}) = 'accepted')::bigint AS accepted,
            COUNT(*) FILTER (WHERE ({EFFECTIVE_STATUS_SQL}) = 'false_positive')::bigint AS false_positive,
            COUNT(*) FILTER (WHERE ({EFFECTIVE_STATUS_SQL}) IN ('open', 'in_progress')
                             AND {LISTED_ON_SQL} IS NOT NULL)::bigint AS open_exploited
         FROM vulnerabilities v
         WHERE v.workspace_id = $1
           AND {visible}
           AND ($3::date IS NULL OR v.found_at >= $3)
           AND ($4::date IS NULL OR v.found_at <= $4)"
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(filters.found_from)
    .bind(filters.found_to)
    .bind(due_soon)
    .fetch_one(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    let exploited_list = exploited::read_list(tx).await?;
    let likelihood_list = likelihood::read_list(tx).await?;

    people::as_seen_by(member.role, &mut vulnerabilities);
    names_as_seen_by(&member, &mut vulnerabilities);

    Ok(VulnerabilityPage {
        access: member,
        vulnerabilities,
        next_before,
        has_more,
        summary,
        exploited_list,
        likelihood_list,
    })
}

#[utoipa::path(
    post, path = "/api/vulnerabilities", operation_id = "createVulnerability",
    request_body = CreateVulnerability,
    responses(
        (status = 200, description = "Original vulnerability returned for an identical retry", body = VulnerabilityResponse),
        (status = 201, description = "Vulnerability recorded with immutable policy due date", body = VulnerabilityResponse),
        (status = 400, description = "Invalid vulnerability fields, CVSS score, or date", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Owner or Program scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "scope_entry_not_in_scope, duplicate_external_key, or request_id_reused", body = ApiError),
        (status = 500, description = "Vulnerability could not be stored", body = ApiError)
    )
)]
pub async fn create(
    State(state): State<AppState>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<CreateVulnerability>, JsonRejection>,
) -> Result<(StatusCode, Json<VulnerabilityResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let title = normalize_title(&input.title)?;
    let description = normalize_description(&input.description)?;
    let affected_scope_id = input
        .affected_scope_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(positive_id)
        .transpose()?;
    let cvss_score_tenths = normalize_cvss_score(input.cvss_score)?;
    let cvss_vector = normalize_cvss_vector(input.cvss_vector.as_deref())?;
    let found_at = valid_day(input.found_at)?;
    let references = normalize_references(&input.references)?;
    let scanner_name = normalize_scanner_name(input.scanner_name.as_deref())?;
    let external_key = normalize_external_key(input.external_key.as_deref())?;

    let policy = effective_policy(&mut tx, &member.workspace_id).await?;
    let severity_scale = input
        .severity_scale
        .unwrap_or(policy.default_severity_scale);

    let canonical = serde_json::json!({
        "source": input.source,
        "title": &title,
        "description": &description,
        "affectedScopeId": affected_scope_id,
        "severity": input.severity,
        "severityScale": severity_scale,
        "cvssScoreTenths": cvss_score_tenths,
        "cvssVector": &cvss_vector,
        "foundAt": found_at,
        "ownerMemberId": &input.owner_member_id,
        "references": &references,
        "scannerName": &scanner_name,
        "externalKey": &external_key,
    });
    let digest = request_digest("create_vulnerability", &canonical)?;

    let replay = sqlx::query_as::<_, (i64, Option<Vec<u8>>)>(
        "SELECT id, request_digest FROM vulnerabilities
         WHERE workspace_id = $1 AND created_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;

    if let Some((existing_id, saved_digest)) = replay {
        if saved_digest.as_deref() != Some(digest.as_slice()) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        let vulnerability = load_vulnerability(
            &mut tx,
            &member,
            Reader::Operator,
            existing_id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok((
            StatusCode::OK,
            Json(VulnerabilityResponse {
                access: member,
                vulnerability,
            }),
        ));
    }

    let max_day = max_found_day(&mut tx).await?;
    if found_at > max_day {
        return Err(invalid_code(ErrorCode::InvalidFoundDate));
    }

    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;
    if let Some(scope_id) = affected_scope_id {
        require_active_scope_entry(&mut tx, &member.workspace_id, scope_id).await?;
    }

    if let (Some(scanner), Some(key)) = (&scanner_name, &external_key) {
        let duplicate = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM vulnerabilities
                WHERE workspace_id = $1
                  AND scanner_name IS NOT NULL
                  AND external_key IS NOT NULL
                  AND lower(scanner_name) = lower($2)
                  AND lower(external_key) = lower($3)
             )",
        )
        .bind(&member.workspace_id)
        .bind(scanner)
        .bind(key)
        .fetch_one(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?;
        if duplicate {
            return Err(conflict(ErrorCode::DuplicateExternalKey));
        }
    }

    let policy_days = policy.days_for(input.severity);
    let due_date = compute_due_date(found_at, policy_days)?;
    let refs_json = serde_json::to_value(&references).map_err(|_| invalid())?;

    let created_id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO vulnerabilities
             (workspace_id, source, title, description, affected_scope_id,
              severity, severity_scale, cvss_score_tenths, cvss_vector,
              found_at, due_date, policy_days_at_recording, owner_member_id,
              status, references_json, scanner_name, external_key,
              created_by_member_id, updated_by_member_id, request_id, request_digest)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                 'open', $14, $15, $16, $17, $17, $18, $19)
         ON CONFLICT (workspace_id, created_by_member_id, request_id) WHERE request_id IS NOT NULL
         DO NOTHING
         RETURNING id",
    )
    .bind(&member.workspace_id)
    .bind(input.source.as_str())
    .bind(&title)
    .bind(&description)
    .bind(affected_scope_id)
    .bind(input.severity.as_str())
    .bind(severity_scale.as_str())
    .bind(cvss_score_tenths)
    .bind(&cvss_vector)
    .bind(found_at)
    .bind(due_date)
    .bind(policy_days)
    .bind(&input.owner_member_id)
    .bind(refs_json)
    .bind(&scanner_name)
    .bind(&external_key)
    .bind(&member.member_id)
    .bind(&input.request_id)
    .bind(digest.as_slice())
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_input)?
    .ok_or_else(|| conflict(ErrorCode::RequestIdReused))?;

    let summary = format!(
        "Recorded {} vulnerability; due date {} ({} days from found date {}).",
        input.severity.as_str(),
        format_human_date(due_date),
        policy_days,
        format_human_date(found_at)
    );
    record_history(
        &mut tx, &member, created_id, "created", &summary, None, None,
    )
    .await?;
    record_event(&mut tx, &member, "vulnerability_created", Some(created_id)).await?;
    tell_owner(&mut tx, &member, created_id).await?;

    let vulnerability = load_vulnerability(
        &mut tx,
        &member,
        Reader::Operator,
        created_id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        StatusCode::CREATED,
        Json(VulnerabilityResponse {
            access: member,
            vulnerability,
        }),
    ))
}

#[utoipa::path(
    get, path = "/api/vulnerabilities/{id}", operation_id = "getVulnerability",
    params(("id" = String, Path, description = "Vulnerability ID")),
    responses(
        (status = 200, description = "Vulnerability record, acceptances, false-positive proposals, history, and reviewer selections", body = VulnerabilityDetail),
        (status = 400, description = "Invalid vulnerability ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Vulnerability unavailable in this scope", body = ApiError),
        (status = 500, description = "Vulnerability could not be read", body = ApiError)
    )
)]
pub async fn detail(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
) -> Result<Json<VulnerabilityDetail>, AppError> {
    let (mut tx, member, reader) = vulnerability_reader(&state, &headers).await?;
    let id = positive_id(&id)?;
    let detail = load_detail(&mut tx, &member, reader, id, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(detail))
}

#[utoipa::path(
    get, path = "/api/vulnerabilities/{id}/history", operation_id = "listVulnerabilityHistory",
    params(
        ("id" = String, Path, description = "Vulnerability ID"),
        ("before" = Option<String>, Query, description = "Use historyNextBefore from vulnerability detail, or nextBefore from the preceding history page")
    ),
    responses(
        (status = 200, description = "Up to 30 vulnerability history entries, newest first", body = VulnerabilityHistoryPage),
        (status = 400, description = "Invalid vulnerability ID or history cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Vulnerability unavailable in this scope", body = ApiError),
        (status = 500, description = "Vulnerability history could not be read", body = ApiError)
    )
)]
pub async fn history(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<VulnerabilityHistoryQuery>, QueryRejection>,
) -> Result<Json<VulnerabilityHistoryPage>, AppError> {
    let (mut tx, member, reader) = vulnerability_reader(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query
        .before
        .as_deref()
        .map(|value| positive_id(value).map_err(|_| invalid_code(ErrorCode::InvalidCursor)))
        .transpose()?;
    require_readable_vulnerability(&mut tx, &member, reader, id).await?;
    let (mut history, next_before) =
        load_history_page(&mut tx, &member.workspace_id, reader, id, before).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, &mut history);
    Ok(Json(VulnerabilityHistoryPage {
        access: member,
        history,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}", operation_id = "updateVulnerability",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = UpdateVulnerability,
    responses(
        (status = 200, description = "Vulnerability metadata or active status updated; due date, found date, and severity remain immutable", body = VulnerabilityResponse),
        (status = 400, description = "Invalid input or CVSS score, or expected_updated_at_required", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability, owner, or Program scope entry unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_not_open, scope_entry_not_in_scope, request_id_reused, or revision_changed when the vulnerability changed since it was read", body = ApiError),
        (status = 500, description = "Vulnerability could not be updated", body = ApiError)
    )
)]
pub async fn update(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<UpdateVulnerability>, JsonRejection>,
) -> Result<Json<VulnerabilityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }
    let title = normalize_title(&input.title)?;
    let description = normalize_description(&input.description)?;
    let affected_scope_id = input
        .affected_scope_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(positive_id)
        .transpose()?;
    let cvss_score_tenths = normalize_cvss_score(input.cvss_score)?;
    let cvss_vector = normalize_cvss_vector(input.cvss_vector.as_deref())?;
    let references = normalize_references(&input.references)?;

    let canonical = serde_json::json!({
        "id": id,
        "title": &title,
        "description": &description,
        "affectedScopeId": affected_scope_id,
        "ownerMemberId": &input.owner_member_id,
        "severityScale": input.severity_scale,
        "cvssScoreTenths": cvss_score_tenths,
        "cvssVector": &cvss_vector,
        "references": &references,
        "status": input.status,
    });
    let digest = request_digest("update_vulnerability", &canonical)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    if check_history_replay(&mut tx, &member, id, "updated", &input.request_id, &digest).await? {
        let vulnerability = load_vulnerability(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(VulnerabilityResponse {
            access: member,
            vulnerability,
        }));
    }

    let today = today_utc(&mut tx).await?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status != "open" && locked.status != "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityNotOpen));
    }
    require_version_read(&locked, input.expected_updated_at)?;

    // Only a new owner has to be an active operator. A vulnerability whose owner has left keeps that
    // owner through a status or details edit, as it does through the bulk status change, so someone
    // else can move the work along; naming another owner is the reassignment.
    if locked.owner_member_id != input.owner_member_id {
        access::require_owner(
            &mut tx,
            &member.workspace_id,
            &input.owner_member_id,
            &ANY_INTERNAL_MEMBER,
        )
        .await?;
    }
    if let Some(scope_id) = affected_scope_id {
        require_active_scope_entry(&mut tx, &member.workspace_id, scope_id).await?;
    }

    let refs_json = serde_json::to_value(&references).map_err(|_| invalid())?;
    sqlx::query(
        "UPDATE vulnerabilities
         SET title = $3,
             description = $4,
             affected_scope_id = $5,
             owner_member_id = $6,
             severity_scale = $7,
             cvss_score_tenths = $8,
             cvss_vector = $9,
             references_json = $10,
             status = $11,
             updated_at = statement_timestamp(),
             updated_by_member_id = $12
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(&title)
    .bind(&description)
    .bind(affected_scope_id)
    .bind(&input.owner_member_id)
    .bind(input.severity_scale.as_str())
    .bind(cvss_score_tenths)
    .bind(&cvss_vector)
    .bind(refs_json)
    .bind(input.status.as_str())
    .bind(&member.member_id)
    .execute(&mut *tx)
    .await
    .map_err(errors::database_input)?;

    let summary = format!("Updated details (status: {}).", input.status.as_str());
    record_history(
        &mut tx,
        &member,
        id,
        "updated",
        &summary,
        Some(&input.request_id),
        Some(&digest),
    )
    .await?;
    record_event(&mut tx, &member, "vulnerability_updated", Some(id)).await?;
    if locked.owner_member_id != input.owner_member_id {
        tell_owner(&mut tx, &member, id).await?;
    }

    let vulnerability = load_vulnerability(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityResponse {
        access: member,
        vulnerability,
    }))
}

#[utoipa::path(
    post, path = "/api/vulnerabilities/{id}/owner", operation_id = "changeVulnerabilityOwner",
    params(("id" = String, Path, description = "Vulnerability ID")),
    request_body = ChangeVulnerabilityOwner,
    responses(
        (status = 200, description = "Vulnerability owner updated without overwriting other fields; identical retries replay", body = VulnerabilityResponse),
        (status = 400, description = "Invalid vulnerability ID, owner or request ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin, session binding or role refused", body = ApiError),
        (status = 404, description = "Vulnerability or owner unavailable in this scope", body = ApiError),
        (status = 409, description = "vulnerability_not_open or request_id_reused", body = ApiError),
        (status = 500, description = "Vulnerability owner could not be updated", body = ApiError)
    )
)]
pub async fn change_owner(
    State(state): State<AppState>,
    Path(id): Path<String>,
    window: Option<Extension<DueSoonWindow>>,
    headers: HeaderMap,
    payload: Result<Json<ChangeVulnerabilityOwner>, JsonRejection>,
) -> Result<Json<VulnerabilityResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    bind_session(
        &member,
        &input.workspace_id,
        &input.member_id,
        Some(&input.request_id),
    )?;
    if !valid_id(&input.owner_member_id) {
        return Err(invalid());
    }

    let canonical = serde_json::json!({
        "id": id,
        "ownerMemberId": &input.owner_member_id,
    });
    let digest = request_digest("change_vulnerability_owner", &canonical)?;

    let mut locked = lock_vulnerability(&mut tx, &member.workspace_id, id).await?;
    if check_history_replay(&mut tx, &member, id, "updated", &input.request_id, &digest).await? {
        let vulnerability = load_vulnerability(
            &mut tx,
            &member,
            Reader::Operator,
            id,
            due_soon_days(window),
        )
        .await?;
        tx.commit().await.map_err(errors::database_unavailable)?;
        return Ok(Json(VulnerabilityResponse {
            access: member,
            vulnerability,
        }));
    }

    let today = today_utc(&mut tx).await?;
    materialize_expired_acceptance_if_needed(&mut tx, &member, &mut locked, today).await?;
    if locked.status != "open" && locked.status != "in_progress" {
        return Err(conflict(ErrorCode::VulnerabilityNotOpen));
    }

    access::require_owner(
        &mut tx,
        &member.workspace_id,
        &input.owner_member_id,
        &ANY_INTERNAL_MEMBER,
    )
    .await?;

    if locked.owner_member_id != input.owner_member_id {
        sqlx::query(
            "UPDATE vulnerabilities
             SET owner_member_id = $3,
                 updated_at = statement_timestamp(),
                 updated_by_member_id = $4
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(id)
        .bind(&input.owner_member_id)
        .bind(&member.member_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;

        record_history(
            &mut tx,
            &member,
            id,
            "updated",
            "Changed owner.",
            Some(&input.request_id),
            Some(&digest),
        )
        .await?;
        record_event(&mut tx, &member, "vulnerability_updated", Some(id)).await?;
        tell_owner(&mut tx, &member, id).await?;
    }

    let vulnerability = load_vulnerability(
        &mut tx,
        &member,
        Reader::Operator,
        id,
        due_soon_days(window),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(VulnerabilityResponse {
        access: member,
        vulnerability,
    }))
}

/// Tells the member who became the owner of the vulnerability.
async fn tell_owner(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<(), AppError> {
    let (title, owner): (String, String) = sqlx::query_as(
        "SELECT title, owner_member_id FROM vulnerabilities WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .fetch_one(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?;
    notices::became_owner(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: "vulnerability",
            id: &id.to_string(),
            title: &title,
            link: &format!("/vulnerabilities/{id}"),
        },
        &owner,
        MANAGE_PROGRAM,
    )
    .await
    .map_err(errors::database_unavailable)
}
