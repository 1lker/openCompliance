//! The approved records of the program that stand behind an evidence item: a policy in force, or
//! the workspace's approved ISO 27001 Statement of Applicability. A link names the record and
//! never one version, so the item follows the version in force, and is missing again once the
//! policy is retired. A member links a record, or the shipped template makes the match certain.

use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgConnection, types::Json as DbJson};
use utoipa::ToSchema;

use super::{
    EvidenceItemResponse, EvidenceItemStatus, ItemPath, due_soon_days, item_path, lock_item,
    read_item, shipped,
};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    config::DueSoonWindow,
    control_register::{
        ControlActivity, record_activity,
        retirement::require_not_retired,
        revisions::{current_revision, require_control, require_own_control},
    },
    errors::{self, conflict, invalid, not_found},
    framework_packs::WriteBinding,
    people::{PersonRef, person_sql},
    validation::positive_id,
};

/// The shipped item that asks for the Statement of Applicability itself.
pub(super) const STATEMENT_ITEM: &str = "risk-assessment/statement-of-applicability";

/// What kind of record stands behind an item.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRecordKind {
    Policy,
    /// The workspace's ISO 27001 Statement of Applicability.
    Statement,
}

impl EvidenceRecordKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Statement => "statement",
        }
    }
}

/// The approved version of a record that counts today.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRecordVersion {
    /// The policy, or the approved version of the statement.
    record_id: String,
    version: i32,
    /// The day a policy's version took effect or was last reviewed, or a statement was approved.
    evidence_on: NaiveDate,
}

/// An approved record linked to an item.
#[derive(Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkedEvidenceRecord {
    link_id: String,
    kind: EvidenceRecordKind,
    /// The policy a policy link names; absent for the statement.
    #[serde(default)]
    #[schema(required = true)]
    policy_id: Option<String>,
    /// The title of the version in force, or of the newest version while none is.
    title: String,
    /// Absent while no approved version is in force, as for a retired policy: the record then
    /// does not count for the item.
    #[serde(default)]
    #[schema(required = true)]
    in_force: Option<EvidenceRecordVersion>,
    linked_at: DateTime<Utc>,
    /// Absent when the shipped template made the match.
    #[serde(default)]
    #[schema(required = true)]
    linked_by: Option<PersonRef>,
}

/// SQL scalar (`jsonb`): the current record links of item `item_alias` as
/// [`LinkedEvidenceRecord`]s, the newest evidence first.
pub(super) fn linked_records_sql(item_alias: &str) -> String {
    format!(
        "(SELECT COALESCE(jsonb_agg(jsonb_build_object(
                    'linkId', rec.id::text, 'kind', rec.kind, 'policyId', rec.policy_id::text,
                    'title', COALESCE(in_force.title, (
                        SELECT draft.title FROM program_policy_revisions draft
                        WHERE (draft.workspace_id, draft.policy_id) = (rec.workspace_id, rec.policy_id)
                        ORDER BY draft.revision DESC LIMIT 1
                    ), ''),
                    'inForce', CASE WHEN in_force.record_id IS NOT NULL THEN jsonb_build_object(
                        'recordId', in_force.record_id::text, 'version', in_force.version,
                        'evidenceOn', in_force.evidence_on) END,
                    'linkedAt', rec.linked_at,
                    'linkedBy', CASE WHEN rec.linked_by_member_id IS NOT NULL THEN {linked_by} END
                 ) ORDER BY in_force.evidence_on DESC NULLS LAST, rec.id), '[]'::jsonb)
          FROM control_evidence_item_records rec
          LEFT JOIN LATERAL evidence_item_record_in_force(rec.workspace_id, rec.policy_id, NULL)
              in_force ON TRUE
          WHERE (rec.workspace_id, rec.item_id) = ({item_alias}.workspace_id, {item_alias}.id)
            AND rec.unlinked_at IS NULL)",
        linked_by = person_sql!("rec.workspace_id", "rec.linked_by_member_id"),
    )
}

/// SQL: whether link `rec` stood at the cut-off `before`, or stands today without one.
fn standing_sql(before: Option<&str>) -> String {
    before.map_or_else(
        || "rec.unlinked_at IS NULL".to_owned(),
        |cutoff| {
            format!(
                "(({cutoff} IS NULL AND rec.unlinked_at IS NULL)
                  OR (rec.linked_at < {cutoff}
                      AND (rec.unlinked_at IS NULL OR rec.unlinked_at >= {cutoff})))"
            )
        },
    )
}

/// SQL scalar (`date`): the newest day the approved records linked to item `item_alias` are
/// evidence for, today or as it was before the cut-off `before`.
pub(super) fn record_evidence_on_sql(item_alias: &str, before: Option<&str>) -> String {
    format!(
        "(SELECT max(in_force.evidence_on)
          FROM control_evidence_item_records rec
          CROSS JOIN LATERAL evidence_item_record_in_force(rec.workspace_id, rec.policy_id, {before})
              in_force
          WHERE (rec.workspace_id, rec.item_id) = ({item_alias}.workspace_id, {item_alias}.id)
            AND {standing})",
        before = before.unwrap_or("NULL"),
        standing = standing_sql(before),
    )
}

/// SQL: a query of `evidence_on`, one row for each approved record in force that stands behind an
/// active item of the control, today or before the cut-off `before`. A control without recurring
/// evidence counts it as it counts an attached document; a recurring period never does.
pub(in crate::control_register) fn control_records_sql(
    workspace: &str,
    control: &str,
    before: Option<&str>,
) -> String {
    let revised = before.map_or_else(String::new, |cutoff| {
        format!(" AND ({cutoff} IS NULL OR r.revised_at < {cutoff})")
    });
    format!(
        "SELECT in_force.evidence_on
         FROM control_evidence_item_records rec
         CROSS JOIN LATERAL evidence_item_record_in_force(rec.workspace_id, rec.policy_id, {before})
             in_force
         WHERE (rec.workspace_id, rec.control_id) = ({workspace}, {control})
           AND {standing}
           AND (SELECT r.status FROM control_evidence_item_revisions r
                WHERE (r.workspace_id, r.item_id) = (rec.workspace_id, rec.item_id){revised}
                ORDER BY r.revision DESC LIMIT 1) = 'active'",
        before = before.unwrap_or("NULL"),
        standing = standing_sql(before),
    )
}

/// Which items and records [`match_templates`] looks at.
pub(crate) enum MatchScope {
    /// A policy that was just published.
    Policy(i64),
    /// The statement that was just approved.
    Statement,
    /// The items a control just got from the starter library.
    Control(i64),
}

/// Links every shipped item in `scope` to the published policy made from the very template the
/// item asks for, and the item that asks for the Statement of Applicability to the approved one.
/// An item that was ever linked to the record is left alone, so a link a member removed stays
/// removed.
pub(crate) async fn match_templates(
    connection: &mut PgConnection,
    member: &Member,
    scope: MatchScope,
) -> Result<(), AppError> {
    let (items, templates): (Vec<&str>, Vec<&str>) = shipped::shipped()?
        .items
        .iter()
        .filter_map(|item| Some((item.id.as_str(), item.policy_template.as_deref()?)))
        .unzip();
    let (policy, control, statement_only) = match scope {
        MatchScope::Policy(policy) => (Some(policy), None, false),
        MatchScope::Statement => (None, None, true),
        MatchScope::Control(control) => (None, Some(control), false),
    };
    let controls = sqlx::query_scalar::<_, i64>(
        "WITH matched AS (
             SELECT item.id, item.control_id, 'policy' AS kind, policy.id AS policy_id
             FROM UNNEST($2::text[], $3::text[]) AS pair (library_item_id, template_id)
             JOIN control_evidence_items item
               ON (item.workspace_id, item.library_item_id) = ($1, pair.library_item_id)
             JOIN program_policies policy
               ON (policy.workspace_id, policy.template_id) = ($1, pair.template_id)
             WHERE NOT $6 AND policy.retired_at IS NULL
               AND ($4::bigint IS NULL OR policy.id = $4)
               AND EXISTS (SELECT 1 FROM program_policy_publications publication
                           WHERE (publication.workspace_id, publication.policy_id) = ($1, policy.id))
             UNION ALL
             SELECT item.id, item.control_id, 'statement', NULL
             FROM control_evidence_items item
             WHERE $4::bigint IS NULL AND (item.workspace_id, item.library_item_id) = ($1, $7)
               AND EXISTS (SELECT 1 FROM iso27001_soa_versions statement
                           WHERE statement.workspace_id = $1 AND statement.status = 'approved')
         ), linked AS (
             INSERT INTO control_evidence_item_records
                 (workspace_id, item_id, control_id, kind, policy_id, matched_by_template)
             SELECT $1, matched.id, matched.control_id, matched.kind, matched.policy_id, true
             FROM matched
             WHERE ($5::bigint IS NULL OR matched.control_id = $5)
               AND NOT EXISTS (
                   SELECT 1 FROM control_evidence_item_records known
                   WHERE (known.workspace_id, known.item_id, known.kind) = ($1, matched.id, matched.kind)
                     AND known.policy_id IS NOT DISTINCT FROM matched.policy_id)
             ON CONFLICT DO NOTHING
             RETURNING control_id
         )
         SELECT DISTINCT control_id FROM linked ORDER BY control_id",
    )
    .bind(&member.workspace_id)
    .bind(&items)
    .bind(&templates)
    .bind(policy)
    .bind(control)
    .bind(statement_only)
    .bind(STATEMENT_ITEM)
    .fetch_all(&mut *connection)
    .await
    .map_err(errors::database_input)?;
    for control in controls {
        let revision = current_revision(connection, member, control).await?;
        record_activity(
            connection,
            member,
            control,
            revision,
            ControlActivity::EvidenceAttached,
        )
        .await?;
    }
    Ok(())
}

/// An approved record a member can link to an item of the control.
#[derive(FromRow, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRecordChoice {
    #[sqlx(json)]
    kind: EvidenceRecordKind,
    /// The policy to link; absent for the statement.
    #[schema(required = true)]
    policy_id: Option<String>,
    title: String,
    version: i32,
    evidence_on: NaiveDate,
}

#[derive(Serialize, ToSchema)]
pub struct EvidenceRecordChoices {
    access: Member,
    /// Policies in force that support the control first, then the others and the approved
    /// Statement of Applicability, by title.
    choices: Vec<EvidenceRecordChoice>,
}

/// The records in force `member` may link on the control. A member who reads only their own
/// controls gets the policies linked to the control, which its page already names to them.
async fn choices(
    connection: &mut PgConnection,
    member: &Member,
    control: i64,
) -> Result<Vec<EvidenceRecordChoice>, AppError> {
    sqlx::query_as::<_, EvidenceRecordChoice>(
        "SELECT to_jsonb(record.kind) AS kind, record.policy_id::text AS policy_id,
                in_force.title, in_force.version, in_force.evidence_on
         FROM (
             SELECT 'policy' AS kind, policy.id AS policy_id,
                    EXISTS (SELECT 1 FROM program_policy_control_links link
                            WHERE (link.workspace_id, link.policy_id, link.control_id) = ($1, policy.id, $2)
                              AND link.unlinked_at IS NULL) AS supports
             FROM program_policies policy WHERE policy.workspace_id = $1
             UNION ALL
             SELECT 'statement', NULL, false
         ) record
         CROSS JOIN LATERAL evidence_item_record_in_force($1, record.policy_id, NULL) in_force
         WHERE $3 OR record.supports
         ORDER BY record.supports DESC, lower(in_force.title), record.policy_id",
    )
    .bind(&member.workspace_id)
    .bind(control)
    .bind(member.contribution_scope().is_none())
    .fetch_all(connection)
    .await
    .map_err(errors::database_unavailable)
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-items/record-choices",
    operation_id = "listControlEvidenceRecordChoices",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "The policies in force and the approved Statement of Applicability the member can link to an item of the control", body = EvidenceRecordChoices),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "The records could not be read", body = ApiError)
    )
)]
pub async fn list_choices(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRecordChoices>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_control(&mut tx, &member, id, false).await?;
    let choices = choices(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceRecordChoices {
        access: member,
        choices,
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LinkItemRecord {
    #[serde(flatten)]
    binding: WriteBinding,
    kind: EvidenceRecordKind,
    /// The policy to link; absent for the statement.
    #[serde(default)]
    policy_id: Option<String>,
}

/// Locks the item for a change by `member`, who may change this control's evidence.
async fn lock_own_item(
    connection: &mut PgConnection,
    member: &Member,
    path: ItemPath,
) -> Result<EvidenceItemStatus, AppError> {
    require_control(connection, member, path.id, true).await?;
    require_own_control(connection, member, path.id).await?;
    let (_, status) = lock_item(connection, member, path).await?;
    Ok(status)
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/{item}/records",
    operation_id = "linkControlEvidenceItemRecord",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID")
    ),
    request_body = LinkItemRecord,
    responses(
        (status = 200, description = "The record is already linked to the item", body = EvidenceItemResponse),
        (status = 201, description = "The record linked to the item, which follows its version in force", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control or item unavailable in this scope, or the record has no approved version in force", body = ApiError),
        (status = 409, description = "The item was retired or the request ID was reused", body = ApiError),
        (status = 500, description = "The link could not be recorded", body = ApiError)
    )
)]
pub async fn link(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<LinkItemRecord>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceItemResponse>), AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let path = item_path(path)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    let policy = input.policy_id.as_deref().map(positive_id).transpose()?;
    if (input.kind == EvidenceRecordKind::Policy) != policy.is_some() {
        return Err(invalid());
    }
    let status = lock_own_item(&mut tx, &member, path).await?;
    let request_id = &input.binding.request_id;
    let recorded = sqlx::query_as::<_, (i64, DbJson<EvidenceRecordKind>, Option<i64>)>(
        "SELECT item_id, to_jsonb(kind), policy_id FROM control_evidence_item_records
         WHERE workspace_id = $1 AND linked_by_member_id = $2 AND request_id = $3",
    )
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(request_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?;
    let status_code = if let Some((item, DbJson(kind), saved_policy)) = recorded {
        if (item, kind, saved_policy) != (path.item, input.kind, policy) {
            return Err(conflict(ErrorCode::RequestIdReused));
        }
        StatusCode::OK
    } else {
        require_not_retired(&mut tx, &member, path.id).await?;
        if status == EvidenceItemStatus::Retired {
            return Err(conflict(ErrorCode::EvidenceItemRetired));
        }
        let offered = choices(&mut tx, &member, path.id).await?;
        if !offered.iter().any(|choice| {
            choice.kind == input.kind && choice.policy_id == policy.map(|id| id.to_string())
        }) {
            return Err(not_found());
        }
        let linked = sqlx::query(
            "INSERT INTO control_evidence_item_records
                (workspace_id, item_id, control_id, kind, policy_id, linked_by_member_id, request_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (workspace_id, item_id, kind, policy_id) WHERE unlinked_at IS NULL DO NOTHING",
        )
        .bind(&member.workspace_id)
        .bind(path.item)
        .bind(path.id)
        .bind(input.kind.as_str())
        .bind(policy)
        .bind(&member.member_id)
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?
        .rows_affected();
        if linked == 0 {
            StatusCode::OK
        } else {
            let revision = current_revision(&mut tx, &member, path.id).await?;
            record_activity(
                &mut tx,
                &member,
                path.id,
                revision,
                ControlActivity::EvidenceAttached,
            )
            .await?;
            StatusCode::CREATED
        }
    };
    let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok((
        status_code,
        Json(EvidenceItemResponse {
            access: member,
            item,
        }),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnlinkItemRecord {
    #[serde(flatten)]
    binding: WriteBinding,
}

#[utoipa::path(
    post, path = "/api/controls/{id}/evidence-items/{item}/records/{link}/unlink",
    operation_id = "unlinkControlEvidenceItemRecord",
    params(
        ("id" = String, Path, description = "Control ID"),
        ("item" = String, Path, description = "Evidence item ID"),
        ("link" = String, Path, description = "Record link ID")
    ),
    request_body = UnlinkItemRecord,
    responses(
        (status = 200, description = "The link is ended and kept as history; the record itself does not change", body = EvidenceItemResponse),
        (status = 400, description = "Invalid input", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Origin or session binding refused", body = ApiError),
        (status = 404, description = "Control, item or link unavailable in this scope", body = ApiError),
        (status = 409, description = "The link was already ended or the request ID was reused", body = ApiError),
        (status = 500, description = "The link could not be ended", body = ApiError)
    )
)]
pub async fn unlink(
    State(state): State<AppState>,
    path: Result<Path<(String, String, String)>, axum::extract::rejection::PathRejection>,
    headers: HeaderMap,
    window: Option<Extension<DueSoonWindow>>,
    payload: Result<Json<UnlinkItemRecord>, JsonRejection>,
) -> Result<Json<EvidenceItemResponse>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Path((id, item, link)) = path.map_err(|_| not_found())?;
    let path = item_path(Ok(Path((id, item))))?;
    let link = positive_id(&link)?;
    let Json(input) = payload.map_err(|_| invalid())?;
    input.binding.authorize(&member)?;
    lock_own_item(&mut tx, &member, path).await?;
    let ended = sqlx::query_as::<_, (Option<String>, Option<String>)>(
        "SELECT unlinked_by_member_id, unlink_request_id FROM control_evidence_item_records
         WHERE workspace_id = $1 AND item_id = $2 AND id = $3 FOR UPDATE",
    )
    .bind(&member.workspace_id)
    .bind(path.item)
    .bind(link)
    .fetch_optional(&mut *tx)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    let request_id = &input.binding.request_id;
    if let (Some(by), Some(request)) = ended {
        if by != member.member_id || &request != request_id {
            return Err(conflict(ErrorCode::LinkAlreadyEnded));
        }
    } else {
        require_not_retired(&mut tx, &member, path.id).await?;
        sqlx::query(
            "UPDATE control_evidence_item_records
             SET unlinked_at = statement_timestamp(), unlinked_by_member_id = $3,
                 unlink_request_id = $4
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&member.workspace_id)
        .bind(link)
        .bind(&member.member_id)
        .bind(request_id)
        .execute(&mut *tx)
        .await
        .map_err(errors::database_input)?;
        let revision = current_revision(&mut tx, &member, path.id).await?;
        record_activity(
            &mut tx,
            &member,
            path.id,
            revision,
            ControlActivity::RecordUnlinked(link),
        )
        .await?;
    }
    let item = read_item(&mut tx, &member, path.id, path.item, due_soon_days(window)).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(EvidenceItemResponse {
        access: member,
        item,
    }))
}
