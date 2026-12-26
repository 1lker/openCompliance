use axum::{
    Json,
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, Postgres, Transaction, types::Json as SqlJson};
use utoipa::ToSchema;

use super::{
    ControlActivity, ControlQuery, PAGE_SIZE, RemovedEvidence, invalid, not_found, positive_id,
    record_activity,
    retirement::require_not_retired,
    revisions::{current_revision, require_control, require_own_control},
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    check_review, check_review_store as reviews,
    checks::{
        CheckStatus, LaterResults, NewerResult, SelfReportedSource, later_result,
        later_result_counts, left_failing, newer_result_json,
    },
    errors,
    people::{PersonRef, person_sql},
};

/// The self-reported source the linked check revision's receipt names, or NULL for a check no
/// script reported.
macro_rules! pinned_self_reported {
    () => {
        "(SELECT receipt.evidence->'selfReported' FROM review_evidence_receipts receipt
          WHERE (receipt.workspace_id, receipt.check_id, receipt.evidence_revision_digest)
              = (control_evidence_links.workspace_id, control_evidence_links.check_id,
                 control_evidence_links.evidence_revision_digest))"
    };
}

const LINK_SELECT: &str = concat!(
    "SELECT workspace_id, id::text AS id, control_revision, check_id, check_title,
            result, checked_at, evidence_revision_digest, linked_at, linked_by_member_id, ",
    person_sql!(
        "control_evidence_links.workspace_id",
        "control_evidence_links.linked_by_member_id"
    ),
    " AS linked_by, ",
    pinned_self_reported!(),
    " AS self_reported
     FROM control_evidence_links WHERE workspace_id=$1 AND control_id=$2 AND removed_at IS NULL"
);

/// SQL: a `CROSS JOIN LATERAL` yielding `counted`: the `check_id`, `result` and `checked_at` the
/// linked check `link` (an alias of `control_evidence_links`) counts with. That is the latest result
/// of its test on the same target, so a resource counts once however many of its results are linked:
/// - a later failure or pass that counts itself takes the place of the linked result, but a pass takes
///   the place of a failure only once that failure is proven fixed (`connector_check_fixed_by`);
/// - a later insufficient result takes the place of an insufficient one, and of a failure proven fixed
///   unless a newer failure stands;
/// - one that was not applicable tested nothing, so the latest failure or pass before it still
///   speaks. It takes the place of a failure only when it ended every failure since the linked check,
///   because all that failed is left out of the tests (`linked_failures_ended`). The link then
///   counts as not applicable, never as passed, and as insufficient evidence once its source or
///   target is gone or its test does not count. It read everything, though, so after a failure proven
///   fixed an insufficient result before it counts no longer.
///
/// - a later failure whose target is no longer read does not count itself, but nobody showed it fixed, so
///   the linked pass counts as insufficient evidence.
///
/// A failure proven fixed never speaks again. When no later result counts, for example because the
/// pass is too old or its source is disconnected, the link counts as insufficient evidence.
///
/// The result counts under its own check, so a control whose test already reads it counts it once.
/// `newest_check_id` is the target's newest result when a failure or an insufficient result is linked,
/// for [`already_said`](super::evidence_schedule::already_said).
/// Every count, state and gap that reads linked checks joins this; the link itself, signed statements
/// and the raw export keep what was recorded.
/// With `before` (a `timestamptz` expression) it is judged as of that moment; a null value is now.
pub fn counted_link_join(link: &str, before: Option<&str>) -> String {
    let workspace = format!("{link}.workspace_id");
    let later = |results| {
        later_result(
            &workspace,
            &format!("{link}.check_id"),
            &format!("{link}.checked_at"),
            before,
            results,
        )
    };
    let proven = before.map_or_else(
        || "TRUE".to_owned(),
        |before| format!("({before} IS NULL OR proof.checked_at < {before})"),
    );
    format!(
        "CROSS JOIN LATERAL (
             SELECT COALESCE(standing.check_id, {link}.check_id) AS check_id,
                    COALESCE(standing.status, {link}.result) AS result,
                    COALESCE(standing.checked_at, {link}.checked_at) AS checked_at,
                    newest.check_id AS newest_check_id
             FROM (SELECT TRUE) linked_check
             LEFT JOIN LATERAL ({newest}) newest ON {link}.result IN ('failed', 'insufficient_evidence')
             LEFT JOIN LATERAL ({answer}) answer ON {link}.result <> 'not_applicable'
             LEFT JOIN LATERAL (
                 SELECT latest.* FROM ({pass}) latest WHERE {link}.result = 'failed'
             ) pass ON TRUE
             -- What proves a linked failure fixed: for a result a script reported, any later pass.
             LEFT JOIN LATERAL (
                 SELECT proof.id AS check_id, proof.checked_at FROM checks proof
                 WHERE {link}.result = 'failed' AND {proven}
                   AND (proof.workspace_id, proof.id)
                     = ({workspace}, connector_check_fixed_by({workspace}, {link}.check_id))
                 UNION ALL
                 SELECT pass.check_id, pass.checked_at
                 WHERE {link}.result = 'failed' AND pass.check_id IS NOT NULL AND pass.provider IS NULL
                 LIMIT 1
             ) fixed ON TRUE
             LEFT JOIN LATERAL {ended} ended ON TRUE
             LEFT JOIN LATERAL (
                 SELECT 1 AS place, newest.check_id, newest.status, newest.checked_at
                 WHERE newest.status = 'insufficient_evidence'
                   AND ({link}.result = 'insufficient_evidence' OR ended.check_id IS NOT NULL
                        OR (fixed.check_id IS NOT NULL
                            AND (answer.status = 'failed' AND {answer_counts}) IS NOT TRUE))
                 UNION ALL
                 SELECT 2, ended.check_id, ended.result, ended.checked_at
                 WHERE ended.result IS NOT NULL
                 UNION ALL
                 SELECT 3, answer.check_id, answer.status, answer.checked_at
                 WHERE answer.check_id IS NOT NULL AND {answer_counts}
                   AND ({link}.result <> 'failed' OR answer.status = 'failed' OR fixed.check_id IS NOT NULL)
                 UNION ALL
                 SELECT 4, answer.check_id, 'insufficient_evidence', answer.checked_at
                 WHERE {link}.result = 'passed' AND {left_failing}
                 UNION ALL
                 SELECT 5, COALESCE(pass.check_id, fixed.check_id), 'insufficient_evidence',
                        COALESCE(pass.checked_at, fixed.checked_at)
                 WHERE fixed.check_id IS NOT NULL
                 ORDER BY 1 LIMIT 1
             ) standing ON TRUE
         ) counted",
        newest = later(LaterResults::Any),
        answer = later(LaterResults::Answers),
        pass = later(LaterResults::Passes),
        ended = linked_failures_ended(link, before),
        answer_counts = later_result_counts(&workspace, "answer", before),
        left_failing = left_failing(&workspace, "answer", before),
    )
}

/// SQL: a call of `linked_failures_ended` for the linked check `link`, as of `before`: a row whose
/// `stands` holds is the run with which the link counts as not applicable.
fn linked_failures_ended(link: &str, before: Option<&str>) -> String {
    format!(
        "linked_failures_ended({link}.workspace_id, {link}.check_id, {link}.result::text, {})",
        before.unwrap_or("NULL")
    )
}

/// SQL condition: the linked check `link` (`control_evidence_links`) is evidence. One that was not
/// applicable is none, and nor is one that counts as not applicable since
/// ([`counted_link_join`]): it must not date its control or cover an item. With `before` (a
/// `timestamptz` expression) it is asked for that moment.
pub(crate) fn link_is_evidence(link: &str, before: Option<&str>) -> String {
    format!(
        "({link}.result <> 'not_applicable'
          AND NOT EXISTS (SELECT 1 FROM {} ended WHERE ended.result = 'not_applicable'))",
        linked_failures_ended(link, before)
    )
}

/// SQL condition: [`link_is_evidence`] today while `before` is NULL. On the last day of a closed audit
/// period, which `before` ends, the result the check was linked with decides.
pub(crate) fn recorded_link_is_evidence(link: &str, before: &str) -> String {
    format!(
        "({link}.result <> 'not_applicable' AND ({before} IS NOT NULL OR {today}))",
        today = link_is_evidence(link, None)
    )
}

/// SQL: [`counted_link_join`] with the result each check was linked with, for the last day of a closed
/// audit period: a result that came later never changes it.
pub(crate) fn recorded_link_join(link: &str) -> String {
    format!(
        "CROSS JOIN LATERAL (
             SELECT {link}.check_id, {link}.result, {link}.checked_at, NULL::text AS newest_check_id
         ) counted"
    )
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttachEvidence {
    workspace_id: String,
    member_id: String,
    expected_revision: i32,
    check_id: String,
    evidence_revision_digest: String,
}

impl AttachEvidence {
    fn validate(&self, member: &Member) -> Result<(), AppError> {
        if self.workspace_id != member.workspace_id {
            return Err(not_found());
        }
        if self.member_id != member.member_id {
            return Err(errors::forbidden(ErrorCode::SessionBindingMismatch));
        }
        if self.expected_revision < 1
            || self.check_id.is_empty()
            || self.check_id.len() > 256
            || self.check_id.contains('\0')
            || !check_review::valid_revision(&self.evidence_revision_digest)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct EvidenceLink {
    id: String,
    control_revision: i32,
    check_id: String,
    check_title: String,
    /// Recorded outcome of the linked check revision.
    result: CheckStatus,
    checked_at: DateTime<Utc>,
    evidence_revision_digest: String,
    linked_at: DateTime<Utc>,
    linked_by_member_id: String,
    #[sqlx(json)]
    linked_by: PersonRef,
    /// Present when a script reported the linked check for a custom rule through an API token:
    /// the result is self-reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<SelfReportedSource>)]
    self_reported: Option<SqlJson<SelfReportedSource>>,
    /// The newest later result of the same rule on the same target or subject, in the list only; absent
    /// when the linked check is the newest. The link itself keeps the result it was made with.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<NewerResult>)]
    newer_result: Option<SqlJson<NewerResult>>,
    /// The result the control counts the link with, in the list only; absent while that is `result`.
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<CountedResult>)]
    counted: Option<SqlJson<CountedResult>>,
}

/// The result a linked check counts with, where that is not the one it was linked with.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct CountedResult {
    result: CheckStatus,
    /// When the run that decides it was checked.
    checked_at: DateTime<Utc>,
    /// What that run said itself. It can differ from `result`: a failure whose target is no longer
    /// read counts as insufficient evidence.
    run_result: CheckStatus,
}

/// The answer to taking a document or a check off a control.
#[derive(Serialize, ToSchema)]
pub struct EvidenceRemovedResponse {
    pub(super) access: Member,
}

#[derive(Serialize, ToSchema)]
pub struct EvidenceLinkResponse {
    access: Member,
    link: EvidenceLink,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceLinkPage {
    access: Member,
    links: Vec<EvidenceLink>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct LinkedControlRevision {
    id: String,
    control_id: String,
    control_revision: i32,
    control_title: String,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedControlPage {
    access: Member,
    links: Vec<LinkedControlRevision>,
    #[schema(required = true)]
    next_before: Option<String>,
}

#[utoipa::path(
    get, path = "/api/checks/{id}/review/revisions/{digest}/control-links", operation_id = "listReceiptControlLinks",
    params(("id" = String, Path, description = "Workspace check ID"),
           ("digest" = String, Path, description = "Exact evidence revision digest"),
           ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")),
    responses(
        (status = 200, description = "Up to 30 control revisions explicitly linked to this evidence revision, newest links first", body = LinkedControlPage),
        (status = 400, description = "Invalid digest or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Check unavailable in this scope", body = ApiError),
        (status = 500, description = "Control links could not be read", body = ApiError)
    )
)]
pub async fn for_receipt(
    State(state): State<AppState>,
    Path((id, digest)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<LinkedControlPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    check_review::require_check(&mut tx, &member, &id, check_review::CheckLock::Read).await?;
    if !check_review::valid_revision(&digest) {
        return Err(invalid());
    }
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    let mut links = sqlx::query_as::<_, LinkedControlRevision>(
        "SELECT l.id::text AS id, l.control_id::text AS control_id, l.control_revision,
                CASE WHEN l.control_revision=1 THEN c.title ELSE r.definition->>'title' END AS control_title
         FROM control_evidence_links l
         JOIN program_controls c ON (c.workspace_id,c.id)=(l.workspace_id,l.control_id)
         LEFT JOIN program_control_revisions r ON (r.workspace_id,r.control_id,r.revision)
                                               =(l.workspace_id,l.control_id,l.control_revision)
         WHERE l.workspace_id=$1 AND l.check_id=$2 AND l.evidence_revision_digest=$3 AND l.removed_at IS NULL
           AND ($4::bigint IS NULL OR l.id < $4)
         ORDER BY l.id DESC LIMIT $5",
    )
    .bind(&member.workspace_id)
    .bind(id)
    .bind(digest)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if links.len() > PAGE_SIZE {
        links.truncate(PAGE_SIZE);
        links.last().map(|link| link.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(LinkedControlPage {
        access: member,
        links,
        next_before,
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PinnedCheck {
    title: String,
    checked_at: DateTime<Utc>,
    status: CheckStatus,
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-links", operation_id = "listControlEvidenceLinks",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("before" = Option<String>, Query, description = "Use nextBefore from the preceding page")
    ),
    responses(
        (status = 200, description = "Up to 30 pinned check revisions across the control history, newest links first", body = EvidenceLinkPage),
        (status = 400, description = "Invalid control ID or page cursor", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "Control evidence links could not be read", body = ApiError)
    )
)]
pub async fn list(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    query: Result<Query<ControlQuery>, QueryRejection>,
) -> Result<Json<EvidenceLinkPage>, AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Query(query) = query.map_err(|_| invalid())?;
    let before = query.before.as_deref().map(positive_id).transpose()?;
    require_control(&mut tx, &member, id, false).await?;
    let mut links = sqlx::query_as::<_, EvidenceLink>(sqlx::AssertSqlSafe(format!(
        // A target that left with its AWS account has no head any more, so its latest run is looked up.
        "SELECT link.*,
                COALESCE({newer_result},
                    (SELECT jsonb_build_object('result', run.status, 'checkedAt', run.checked_at,
                                               'replacesPass', FALSE)
                     FROM ({latest}) run WHERE run.check_id <> link.check_id)) AS newer_result,
                CASE WHEN counted.result <> link.result
                     THEN jsonb_build_object('result', counted.result, 'checkedAt', counted.checked_at,
                              'runResult', (SELECT run.status FROM checks run
                                            WHERE (run.workspace_id, run.id)
                                                = (link.workspace_id, counted.check_id)))
                END AS counted
         FROM (
             {LINK_SELECT} AND ($3::bigint IS NULL OR control_evidence_links.id < $3)
             ORDER BY control_evidence_links.id DESC LIMIT $4
         ) link {counted_link} ORDER BY link.id::bigint DESC",
        newer_result = newer_result_json("$1", "link.check_id", "link.checked_at"),
        latest = later_result(
            "link.workspace_id",
            "link.check_id",
            "link.checked_at",
            None,
            LaterResults::Any,
        ),
        counted_link = counted_link_join("link", None),
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(before)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let next_before = if links.len() > PAGE_SIZE {
        links.truncate(PAGE_SIZE);
        links.last().map(|link| link.id.clone())
    } else {
        None
    };
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceLinkPage {
        access: member,
        links,
        next_before,
    }))
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-links", operation_id = "attachControlEvidence",
    params(("id" = String, Path, description = "Control ID")), request_body = AttachEvidence,
    responses(
        (status = 200, description = "The exact evidence link already exists", body = EvidenceLinkResponse),
        (status = 201, description = "The selected check revision was pinned to the current control revision", body = EvidenceLinkResponse),
        (status = 400, description = "Invalid control, check or evidence revision identifiers", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or check unavailable in this scope", body = ApiError),
        (status = 409, description = "The selected control or evidence revision changed", body = ApiError),
        (status = 500, description = "The evidence revision or its link could not be stored", body = ApiError)
    )
)]
pub async fn attach(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AttachEvidence>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceLinkResponse>), AppError> {
    let (mut tx, member) = crate::access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.validate(&member)?;
    require_control(&mut tx, &member, id, true).await?;
    super::revisions::require_own_control(&mut tx, &member, id).await?;
    require_not_retired(&mut tx, &member, id).await?;

    let (link, created) = ensure_link_row(
        &state,
        &mut tx,
        &member,
        id,
        input.expected_revision,
        &input.check_id,
        &input.evidence_revision_digest,
        false,
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(EvidenceLinkResponse {
            access: member,
            link,
        }),
    ))
}

/// Ensures the exact check revision is pinned to `(control_id, expected_revision)` and returns the
/// link ID together with whether a new row was created. When `reject_not_applicable` is true,
/// refuses a check whose result is `not_applicable` with `409 evidence_check_not_applicable`
/// before writing any receipt or link row.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn ensure_link(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    control_id: i64,
    expected_revision: i32,
    check_id: &str,
    evidence_revision_digest: &str,
    reject_not_applicable: bool,
) -> Result<(i64, bool), AppError> {
    let (link, created) = ensure_link_row(
        state,
        tx,
        member,
        control_id,
        expected_revision,
        check_id,
        evidence_revision_digest,
        reject_not_applicable,
    )
    .await?;
    Ok((positive_id(&link.id)?, created))
}

#[allow(clippy::too_many_arguments)]
async fn ensure_link_row(
    state: &AppState,
    tx: &mut Transaction<'_, Postgres>,
    member: &Member,
    id: i64,
    expected_revision: i32,
    check_id: &str,
    evidence_revision_digest: &str,
    reject_not_applicable: bool,
) -> Result<(EvidenceLink, bool), AppError> {
    if let Some(link) = existing_link(
        tx,
        member,
        id,
        expected_revision,
        check_id,
        evidence_revision_digest,
    )
    .await?
    {
        if reject_not_applicable {
            let tombstoned: bool = sqlx::query_scalar(
                "SELECT COALESCE(
                     (SELECT tombstoned_at IS NOT NULL FROM checks WHERE workspace_id=$1 AND id=$2),
                     FALSE
                 ) OR COALESCE(
                     (SELECT tombstoned_at IS NOT NULL FROM review_evidence_receipts
                      WHERE workspace_id=$1 AND check_id=$2 AND evidence_revision_digest=$3),
                     FALSE
                 )",
            )
            .bind(&member.workspace_id)
            .bind(check_id)
            .bind(evidence_revision_digest)
            .fetch_one(&mut **tx)
            .await
            .map_err(errors::database_unavailable)?;
            if tombstoned {
                return Err(errors::conflict(ErrorCode::EvidenceTombstoned));
            }
            if link.result == CheckStatus::NotApplicable {
                return Err(errors::conflict(ErrorCode::EvidenceCheckNotApplicable));
            }
        }
        return Ok((link, false));
    }
    if current_revision(tx, member, id).await? != expected_revision {
        return Err(errors::conflict(ErrorCode::RevisionChanged));
    }
    let tombstoned: bool = sqlx::query_scalar(
        "SELECT tombstoned_at IS NOT NULL FROM checks WHERE workspace_id=$1 AND id=$2 FOR SHARE",
    )
    .bind(&member.workspace_id)
    .bind(check_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if tombstoned {
        return Err(errors::conflict(ErrorCode::EvidenceTombstoned));
    }

    let revision = check_review::evidence_revision(state, tx, member, check_id).await?;
    if revision.digest != evidence_revision_digest {
        return Err(errors::conflict(ErrorCode::EvidenceRevisionChanged));
    }
    let pinned =
        PinnedCheck::deserialize(&revision.evidence).map_err(|_| evidence_unavailable())?;
    if reject_not_applicable && pinned.status == CheckStatus::NotApplicable {
        return Err(errors::conflict(ErrorCode::EvidenceCheckNotApplicable));
    }
    reviews::save_receipt(
        tx,
        member,
        check_id,
        &revision.digest,
        &revision.evidence,
        revision.capture_digest(),
    )
    .await
    .map_err(|_| evidence_unavailable())?;

    let link = sqlx::query_as(concat!(
        "INSERT INTO control_evidence_links
             (workspace_id,control_id,control_revision,check_id,evidence_revision_digest,
              check_title,result,checked_at,linked_by_member_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
         RETURNING id::text AS id, control_revision, check_id, check_title, result, checked_at,
                   evidence_revision_digest, linked_at, linked_by_member_id, ",
        person_sql!(
            "control_evidence_links.workspace_id",
            "control_evidence_links.linked_by_member_id"
        ),
        " AS linked_by, ",
        pinned_self_reported!(),
        " AS self_reported"
    ))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(expected_revision)
    .bind(check_id)
    .bind(&revision.digest)
    .bind(&pinned.title)
    .bind(pinned.status)
    .bind(pinned.checked_at)
    .bind(&member.member_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(errors::database_input)?;
    record_activity(
        tx,
        member,
        id,
        expected_revision,
        ControlActivity::EvidenceAttached,
    )
    .await?;
    Ok((link, true))
}

async fn existing_link(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
    expected_revision: i32,
    check_id: &str,
    evidence_revision_digest: &str,
) -> Result<Option<EvidenceLink>, AppError> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "{LINK_SELECT} AND control_revision=$3 AND check_id=$4 AND evidence_revision_digest=$5"
    )))
    .bind(&member.workspace_id)
    .bind(id)
    .bind(expected_revision)
    .bind(check_id)
    .bind(evidence_revision_digest)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    delete, path = "/api/controls/{id}/evidence-links/{link}", operation_id = "removeControlEvidenceLink",
    params(("id" = String, Path, description = "Control ID"), ("link" = String, Path, description = "Evidence link ID")),
    responses(
        (status = 200, description = "The check no longer counts for the control or its evidence items; the link stays as history", body = EvidenceRemovedResponse),
        (status = 400, description = "Invalid control or link ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or role refused", body = ApiError),
        (status = 404, description = "Control or link unavailable in this scope", body = ApiError),
        (status = 409, description = "Control is retired, or the link was already removed (link_already_ended)", body = ApiError),
        (status = 500, description = "The link could not be removed", body = ApiError)
    )
)]
pub async fn remove(
    State(state): State<AppState>,
    Path((id, link)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRemovedResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    remove_evidence(
        &mut tx,
        &member,
        id,
        RemovedEvidence::Check(positive_id(&link)?),
    )
    .await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceRemovedResponse { access: member }))
}

/// Takes a pinned document or a linked check off a control and records who did. The row stays, with
/// who linked it: an audit or a signed statement that already holds the evidence keeps its own copy.
pub(super) async fn remove_evidence(
    connection: &mut PgConnection,
    member: &Member,
    control_id: i64,
    evidence: RemovedEvidence,
) -> Result<(), AppError> {
    require_control(&mut *connection, member, control_id, true).await?;
    require_own_control(&mut *connection, member, control_id).await?;
    require_not_retired(&mut *connection, member, control_id).await?;
    let (table, link) = match evidence {
        RemovedEvidence::Document(pin) => ("control_document_pins", pin),
        RemovedEvidence::Check(link) => ("control_evidence_links", link),
    };
    let is_removed: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT removed_at IS NOT NULL FROM {table}
         WHERE workspace_id=$1 AND control_id=$2 AND id=$3 FOR UPDATE"
    )))
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(link)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if is_removed {
        return Err(errors::conflict(ErrorCode::LinkAlreadyEnded));
    }
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE {table} SET removed_at=statement_timestamp(), removed_by_member_id=$4
         WHERE workspace_id=$1 AND control_id=$2 AND id=$3"
    )))
    .bind(&member.workspace_id)
    .bind(control_id)
    .bind(link)
    .bind(&member.member_id)
    .execute(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    let revision = current_revision(&mut *connection, member, control_id).await?;
    record_activity(
        connection,
        member,
        control_id,
        revision,
        ControlActivity::EvidenceRemoved(evidence),
    )
    .await
}

fn evidence_unavailable() -> AppError {
    AppError::internal(ErrorCode::EvidenceUnavailable)
}
