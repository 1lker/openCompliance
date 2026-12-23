//! The person named as approver of a DPIA, a transfer assessment or a DPIA screening approves it from
//! their own account. Naming them saves a version that waits and tells them; approving it adds a
//! version they recorded, which keeps who submitted it.

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{DPIA_APPROVERS, payload_digest, store, validate_binding};
use crate::{
    ApiError, AppError, AppState, ErrorCode,
    access::{self, Member},
    control_register::TODAY_UTC,
    errors::{self, conflict, forbidden, invalid, not_found, unprocessable},
    notices::{self, Approvers, Change},
    notification_events::NotificationEventKind,
    validation::positive_id,
};

#[derive(Serialize, Deserialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    Dpia,
    Transfer,
    Screening,
}

impl ApprovalKind {
    /// The notice's record kind.
    const fn record(self) -> &'static str {
        match self {
            Self::Dpia => "dpia",
            Self::Transfer => "transfer_assessment",
            Self::Screening => "dpia_screening",
        }
    }

    const fn table(self) -> &'static str {
        match self {
            Self::Dpia => "processing_activity_dpias",
            Self::Transfer => "vendor_transfer_assessments",
            Self::Screening => "processing_activity_dpia_screenings",
        }
    }

    /// The member who recorded a version, and the approver it names, over the alias `v`.
    const fn people(self) -> (&'static str, &'static str) {
        match self {
            Self::Dpia | Self::Transfer => {
                ("v.recorded_by_member_id", "v.assessment->>'approverId'")
            }
            Self::Screening => ("v.screened_by_member_id", "v.approver_member_id"),
        }
    }

    /// The column that names the activity or vendor a version belongs to.
    const fn parent(self) -> &'static str {
        match self {
            Self::Dpia | Self::Screening => "activity_id",
            Self::Transfer => "vendor_id",
        }
    }

    fn link(self, id: i64, parent: i64) -> String {
        match self {
            Self::Dpia => format!("/privacy/dpias?record={id}"),
            Self::Transfer => format!("/privacy/transfer-assessments?record={id}"),
            Self::Screening => format!("/privacy/processing-activities/{parent}?tab=dpia"),
        }
    }
}

/// The name of the activity or vendor, which titles the notice.
async fn title(
    connection: &mut PgConnection,
    workspace: &str,
    kind: ApprovalKind,
    parent: i64,
) -> Result<String, AppError> {
    let sql = match kind {
        ApprovalKind::Dpia | ApprovalKind::Screening => {
            "SELECT name FROM processing_activity_revisions
             WHERE workspace_id=$1 AND activity_id=$2 ORDER BY revision DESC LIMIT 1"
        }
        ApprovalKind::Transfer => {
            "SELECT name FROM vendor_current WHERE workspace_id=$1 AND vendor_id=$2"
        }
    };
    sqlx::query_scalar(sql)
        .bind(workspace)
        .bind(parent)
        .fetch_one(connection)
        .await
        .map_err(errors::database_unavailable)
}

/// Tells `approver` that version `id` waits for them.
pub(super) async fn ask(
    connection: &mut PgConnection,
    member: &Member,
    kind: ApprovalKind,
    id: i64,
    parent: i64,
    approver: &str,
) -> Result<(), AppError> {
    let title = title(connection, &member.workspace_id, kind, parent).await?;
    notices::approval_asked(
        connection,
        Change {
            workspace: &member.workspace_id,
            actor: Some(&member.member_id),
            kind: kind.record(),
            id: &id.to_string(),
            title: &title,
            link: &kind.link(id, parent),
        },
        NotificationEventKind::ApprovalRequested,
        "1",
        Approvers::Named(vec![approver.to_owned()]),
        &[&member.member_id],
    )
    .await
    .map_err(errors::database_unavailable)
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovePrivacyAssessment {
    workspace_id: String,
    member_id: String,
    request_id: String,
    kind: ApprovalKind,
    /// The version that waits for the member's approval.
    id: String,
}

#[utoipa::path(post,path="/api/privacy-assessments/approval",operation_id="approvePrivacyAssessment",
request_body=ApprovePrivacyAssessment,responses((status=200,body=String,description="Approved version, also for an identical retry"),(status=403,body=ApiError,description="The member is not the named approver (not_named_approver)"),(status=404,body=ApiError,description="Unavailable version"),(status=409,body=ApiError,description="The version no longer waits for approval (revision_changed), its activity was screened again (dpia_screening_changed, dpia_not_required) or its vendor relationship ended (vendor_ended)"),(status=422,body=ApiError,description="The activity now needs a recorded reason for skipping a DPIA")))]
pub async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ApprovePrivacyAssessment>, JsonRejection>,
) -> Result<Json<String>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    validate_binding(
        &member,
        &input.workspace_id,
        &input.member_id,
        &input.request_id,
    )?;
    let id = append_approval(&mut tx, &member, &input).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(id.to_string()))
}

async fn append_approval(
    connection: &mut PgConnection,
    member: &Member,
    input: &ApprovePrivacyAssessment,
) -> Result<i64, AppError> {
    let workspace = member.workspace_id.as_str();
    let kind = input.kind;
    let (table, parent_column) = (kind.table(), kind.parent());
    let (recorder, approver) = kind.people();
    let id = positive_id(&input.id)?;
    let digest = payload_digest(input)?;

    let parent = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
        "SELECT {parent_column} FROM {table} WHERE workspace_id=$1 AND id=$2"
    )))
    .bind(workspace)
    .bind(id)
    .fetch_optional(&mut *connection)
    .await
    .map_err(errors::database_unavailable)?
    .ok_or_else(not_found)?;
    if kind == ApprovalKind::Transfer {
        sqlx::query("SELECT 1 FROM vendors WHERE workspace_id=$1 AND id=$2 FOR UPDATE")
            .bind(workspace)
            .bind(parent)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
    } else {
        store::lock_activity(&mut *connection, workspace, parent, true).await?;
    }

    if let Some((existing, stored)) =
        sqlx::query_as::<_, (i64, Vec<u8>)>(sqlx::AssertSqlSafe(format!(
            "SELECT v.id, v.request_digest FROM {table} v
             WHERE v.workspace_id=$1 AND v.{parent_column}=$2 AND {recorder}=$3 AND v.request_id=$4"
        )))
        .bind(workspace)
        .bind(parent)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .fetch_optional(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?
    {
        return if stored == digest {
            Ok(existing)
        } else {
            Err(conflict(ErrorCode::RequestIdReused))
        };
    }

    let superseded = match kind {
        ApprovalKind::Transfer => "n.previous_id=v.id",
        ApprovalKind::Dpia => "n.activity_id=v.activity_id AND n.version>v.version",
        ApprovalKind::Screening => "n.activity_id=v.activity_id AND n.id>v.id",
    };
    let (waits, named, submitter) =
        sqlx::query_as::<_, (bool, Option<String>, String)>(sqlx::AssertSqlSafe(format!(
            "SELECT v.awaiting_approval AND NOT EXISTS (
                        SELECT FROM {table} n WHERE n.workspace_id=v.workspace_id AND {superseded}),
                    {approver}, {recorder}
             FROM {table} v WHERE v.workspace_id=$1 AND v.id=$2"
        )))
        .bind(workspace)
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    if !waits {
        return Err(conflict(ErrorCode::RevisionChanged));
    }
    if named.as_deref() != Some(member.member_id.as_str()) || submitter == member.member_id {
        return Err(forbidden(ErrorCode::NotNamedApprover));
    }

    let sql = match kind {
        ApprovalKind::Dpia => {
            require_current_screening(connection, workspace, parent, id).await?;
            approve_dpia_sql()
        }
        ApprovalKind::Transfer => {
            require_open_vendor(connection, workspace, parent).await?;
            approve_transfer_sql()
        }
        ApprovalKind::Screening => {
            require_reason(connection, workspace, parent, id).await?;
            APPROVE_SCREENING.to_owned()
        }
    };
    let approved = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .bind(id)
        .bind(&member.member_id)
        .bind(&input.request_id)
        .bind(digest.as_slice())
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_input)?;
    if kind == ApprovalKind::Dpia {
        copy_dpia_links(connection, workspace, id, approved).await?;
    }
    let event = match kind {
        ApprovalKind::Dpia => Some("processing_dpia_recorded"),
        ApprovalKind::Screening => Some("processing_dpia_screened"),
        ApprovalKind::Transfer => None,
    };
    if let Some(event) = event {
        store::record_event(
            connection,
            workspace,
            &member.member_id,
            event,
            None,
            Some(&parent.to_string()),
        )
        .await?;
    }

    let title = title(connection, workspace, kind, parent).await?;
    notices::decided(
        connection,
        Change {
            workspace,
            actor: Some(&member.member_id),
            kind: kind.record(),
            id: &approved.to_string(),
            title: &title,
            link: &kind.link(approved, parent),
        },
        "1",
        &submitter,
    )
    .await
    .map_err(errors::database_unavailable)?;
    Ok(approved)
}

/// The approved copy of a waiting assessment: the same content, approved today.
fn approved_assessment() -> String {
    format!("v.assessment || jsonb_build_object('status','approved','approvalDate',{TODAY_UTC})")
}

fn approve_dpia_sql() -> String {
    format!(
        "INSERT INTO processing_activity_dpias
             (workspace_id,activity_id,version,screening_id,description,necessity_and_proportionality,
              measures,dpo_advice,residual_risk,assessment,decision,approver_member_id,decided_at,
              recorded_by_member_id,submitted_by_member_id,submitted_at,request_id,request_digest)
         SELECT v.workspace_id,v.activity_id,v.version+1,v.screening_id,v.description,
                v.necessity_and_proportionality,v.measures,v.dpo_advice,v.residual_risk,{assessment},
                (v.assessment->>'outcome')::dpia_decision,$3,statement_timestamp(),
                $3,v.recorded_by_member_id,v.recorded_at,$4,$5
         FROM processing_activity_dpias v WHERE v.workspace_id=$1 AND v.id=$2 RETURNING id",
        assessment = approved_assessment(),
    )
}

fn approve_transfer_sql() -> String {
    format!(
        "INSERT INTO vendor_transfer_assessments
             (workspace_id,vendor_id,vendor_revision,activity_id,previous_id,destination,description,
              mechanism,risks,safeguards,residual_risk,assessment,decision,
              recorded_by_member_id,submitted_by_member_id,submitted_at,request_id,request_digest)
         SELECT v.workspace_id,v.vendor_id,v.vendor_revision,v.activity_id,v.id,v.destination,v.description,
                v.mechanism,v.risks,v.safeguards,v.residual_risk,{assessment},v.assessment->>'outcome',
                $3,v.recorded_by_member_id,v.recorded_at,$4,$5
         FROM vendor_transfer_assessments v WHERE v.workspace_id=$1 AND v.id=$2 RETURNING id",
        assessment = approved_assessment(),
    )
}

const APPROVE_SCREENING: &str = "INSERT INTO processing_activity_dpia_screenings
        (workspace_id,activity_id,activity_revision,answers,outcome,reason,approver_member_id,
         screened_by_member_id,submitted_by_member_id,submitted_at,request_id,request_digest)
     SELECT v.workspace_id,v.activity_id,v.activity_revision,v.answers,v.outcome,v.reason,$3,
            $3,v.screened_by_member_id,v.screened_at,$4,$5
     FROM processing_activity_dpia_screenings v WHERE v.workspace_id=$1 AND v.id=$2 RETURNING id";

async fn copy_dpia_links(
    connection: &mut PgConnection,
    workspace: &str,
    from: i64,
    to: i64,
) -> Result<(), AppError> {
    for sql in [
        "INSERT INTO processing_activity_dpia_risks (workspace_id,dpia_id,risk_id)
         SELECT workspace_id,$3,risk_id FROM processing_activity_dpia_risks
         WHERE workspace_id=$1 AND dpia_id=$2",
        "INSERT INTO dpia_additional_activities (workspace_id,dpia_id,activity_id)
         SELECT workspace_id,$3,activity_id FROM dpia_additional_activities
         WHERE workspace_id=$1 AND dpia_id=$2",
    ] {
        sqlx::query(sql)
            .bind(workspace)
            .bind(from)
            .bind(to)
            .execute(&mut *connection)
            .await
            .map_err(errors::database_input)?;
    }
    Ok(())
}

/// A transfer to a vendor whose relationship ended has nothing left to approve.
async fn require_open_vendor(
    connection: &mut PgConnection,
    workspace: &str,
    vendor: i64,
) -> Result<(), AppError> {
    let open = sqlx::query_scalar::<_, bool>(
        "SELECT status <> 'ended' FROM vendor_current WHERE workspace_id=$1 AND vendor_id=$2",
    )
    .bind(workspace)
    .bind(vendor)
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if open == Some(true) {
        Ok(())
    } else {
        Err(conflict(ErrorCode::VendorEnded))
    }
}

/// A DPIA answers one screening. Approving it after the activity was screened again would complete a
/// screening that nobody assessed.
async fn require_current_screening(
    connection: &mut PgConnection,
    workspace: &str,
    activity: i64,
    dpia: i64,
) -> Result<(), AppError> {
    let current = store::latest_required_screening(connection, workspace, activity)
        .await?
        .ok_or_else(|| conflict(ErrorCode::DpiaNotRequired))?;
    let assessed = sqlx::query_scalar::<_, Option<i64>>(
        "SELECT screening_id FROM processing_activity_dpias WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace)
    .bind(dpia)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if assessed == Some(current) {
        Ok(())
    } else {
        Err(conflict(ErrorCode::DpiaScreeningChanged))
    }
}

/// The activity may have become large scale with special categories since the screening was submitted.
/// Skipping a DPIA then needs a reason, which the approver cannot add.
async fn require_reason(
    connection: &mut PgConnection,
    workspace: &str,
    activity: i64,
    screening: i64,
) -> Result<(), AppError> {
    let missing = sqlx::query_scalar::<_, bool>(
        "SELECT r.special_categories AND r.large_scale AND s.reason IS NULL
         FROM processing_activity_dpia_screenings s
         JOIN processing_activity_revisions r
           ON (r.workspace_id,r.activity_id)=(s.workspace_id,s.activity_id)
         WHERE s.workspace_id=$1 AND s.activity_id=$2 AND s.id=$3
         ORDER BY r.revision DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(activity)
    .bind(screening)
    .fetch_one(connection)
    .await
    .map_err(errors::database_unavailable)?;
    if missing {
        return Err(unprocessable(
            ErrorCode::DpiaOverrideRequiresReasonAndApprover,
        ));
    }
    Ok(())
}

/// A member may name `approver`: somebody else who can approve.
pub(super) async fn require_other_approver(
    connection: &mut PgConnection,
    member: &Member,
    approver: &str,
) -> Result<(), AppError> {
    if approver == member.member_id {
        return Err(forbidden(ErrorCode::IndependentApproverRequired));
    }
    access::require_admitted_member(connection, &member.workspace_id, approver, &DPIA_APPROVERS)
        .await?;
    Ok(())
}
