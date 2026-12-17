//! Who new work goes to by default: the holder of the responsibility the work belongs to.
//!
//! A policy drafted from a template is owned by the holder of its main starter control's
//! responsibility. A new evidence request on a control is offered the control's own evidence
//! assignee when it names one, otherwise the holder of the control's responsibility, otherwise
//! the control's owner. A default is only ever someone who may take the work; when nobody
//! qualifies there is none, and the caller keeps what it did before.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
};
use serde::Serialize;
use sqlx::PgConnection;
use utoipa::ToSchema;

use super::{ResponsibilityKey, holders, of_entry};
use crate::{
    ApiError, AppError, AppState,
    access::{self, Member, Role},
    control_register::{
        current_control_definitions_including_retired,
        evidence_requests::assignee_eligibility,
        policy_templates::PolicyTemplate,
        revisions::{require_control, require_own_control},
    },
    errors,
    people::{self, NamesPeople, PersonRef, person_json},
    validation::positive_id,
};

/// The responsibility a policy template belongs to: that of its main starter control, or of the
/// first starter control it lists when the template names no main one.
fn of_template(template: &PolicyTemplate) -> Option<ResponsibilityKey> {
    template
        .shipped_primary_starter_control
        .as_deref()
        .or_else(|| template.starter_controls.first().map(String::as_str))
        .and_then(of_entry)
}

/// The owner a policy drafted from `template` gets: the holder of the template's responsibility
/// when that holder may own a policy (an operator), otherwise nobody, and the policy goes to
/// whoever drafts it.
pub(crate) async fn policy_owner(
    connection: &mut PgConnection,
    workspace: &str,
    template: &PolicyTemplate,
) -> Result<Option<String>, AppError> {
    let Some(key) = of_template(template) else {
        return Ok(None);
    };
    let Some(holder) = holders(&mut *connection, workspace).await?.remove(&key) else {
        return Ok(None);
    };
    match access::require_workspace_role(connection, workspace, &holder, Role::Operator).await {
        Ok(()) => Ok(Some(holder)),
        Err(error) if error.is_not_found() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Why a member is the default assignee of a control's new evidence request.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DefaultAssigneeSource {
    /// The control names them as its evidence assignee.
    ControlAssignee,
    /// They hold the responsibility the control belongs to.
    Responsibility,
    /// They own the control.
    ControlOwner,
}

/// The member a new evidence request on a control is offered first.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct DefaultAssignee {
    member_id: String,
    person: PersonRef,
    source: DefaultAssigneeSource,
    /// The responsibility they hold, when that is why they are offered.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    responsibility: Option<ResponsibilityKey>,
    /// The workspace's name for that responsibility.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(required = false)]
    responsibility_name: Option<String>,
}

impl NamesPeople for DefaultAssignee {
    fn people(&mut self) -> Vec<&mut PersonRef> {
        vec![&mut self.person]
    }
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequestDefault {
    access: Member,
    /// Null when nobody who may be asked for evidence stands behind the control.
    #[schema(required = true)]
    assignee: Option<DefaultAssignee>,
}

/// The name the workspace gave `key`, or the shipped one while it was never changed.
async fn name_of(
    connection: &mut PgConnection,
    workspace: &str,
    key: ResponsibilityKey,
) -> Result<String, AppError> {
    let named: Option<String> = sqlx::query_scalar(
        "SELECT name FROM program_responsibility_changes
         WHERE workspace_id = $1 AND responsibility = $2
         ORDER BY revision DESC LIMIT 1",
    )
    .bind(workspace)
    .bind(key.as_str())
    .fetch_optional(connection)
    .await
    .map_err(errors::database_unavailable)?;
    Ok(named.unwrap_or_else(|| key.default_name().to_owned()))
}

/// The default assignee of a new evidence request on control `id` of the member's workspace.
async fn default_assignee(
    connection: &mut PgConnection,
    member: &Member,
    id: i64,
) -> Result<Option<DefaultAssignee>, AppError> {
    let workspace = member.workspace_id.as_str();
    let (owner, assignee, entry): (Option<String>, Option<String>, Option<String>) =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT control.definition->>'ownerMemberId',
                    control.definition->>'evidenceAssigneeMemberId',
                    (SELECT entry.library_entry_id FROM control_adoption_entries entry
                     WHERE (entry.workspace_id, entry.control_id) = ($1, control.id)
                       AND entry.library_entry_id IS NOT NULL
                     ORDER BY entry.library_entry_id LIMIT 1)
             FROM ({controls}) control WHERE control.id = $2",
            controls = current_control_definitions_including_retired(),
        )))
        .bind(workspace)
        .bind(id)
        .fetch_one(&mut *connection)
        .await
        .map_err(errors::database_unavailable)?;
    let key = entry.as_deref().and_then(of_entry);
    let holder = match key {
        Some(key) => holders(&mut *connection, workspace).await?.remove(&key),
        None => None,
    };
    let candidates = [
        (assignee, DefaultAssigneeSource::ControlAssignee),
        (holder, DefaultAssigneeSource::Responsibility),
        (owner, DefaultAssigneeSource::ControlOwner),
    ];
    for (candidate, source) in candidates {
        let Some(member_id) = candidate else { continue };
        if assignee_eligibility(&mut *connection, workspace, &member_id)
            .await?
            .is_err()
        {
            continue;
        }
        let person: sqlx::types::Json<PersonRef> =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                "SELECT {person} FROM (SELECT $1::text AS workspace_id, $2::text AS member_id) named",
                person = person_json("named.workspace_id", "named.member_id"),
            )))
            .bind(workspace)
            .bind(&member_id)
            .fetch_one(&mut *connection)
            .await
            .map_err(errors::database_unavailable)?;
        let responsibility = key.filter(|_| source == DefaultAssigneeSource::Responsibility);
        let responsibility_name = match responsibility {
            Some(key) => Some(name_of(&mut *connection, workspace, key).await?),
            None => None,
        };
        return Ok(Some(DefaultAssignee {
            member_id,
            person: person.0,
            source,
            responsibility,
            responsibility_name,
        }));
    }
    Ok(None)
}

#[utoipa::path(
    get, path = "/api/controls/{id}/evidence-request-default",
    operation_id = "getControlEvidenceRequestDefault",
    params(("id" = String, Path, description = "Control ID")),
    responses(
        (status = 200, description = "The member a new evidence request on the control is offered first: the control's evidence assignee, else the holder of its responsibility, else its owner", body = EvidenceRequestDefault),
        (status = 400, description = "Invalid control ID", body = ApiError),
        (status = 401, description = "Sign-in required", body = ApiError),
        (status = 403, description = "Role not allowed", body = ApiError),
        (status = 404, description = "Control unavailable in this scope", body = ApiError),
        (status = 500, description = "The default could not be read", body = ApiError)
    )
)]
pub async fn evidence_request_default(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<EvidenceRequestDefault>, AppError> {
    let (mut tx, member) = access::guard(&state, &headers).await?;
    let id = positive_id(&id)?;
    require_control(&mut tx, &member, id, false).await?;
    require_own_control(&mut tx, &member, id).await?;
    let mut assignee = default_assignee(&mut tx, &member, id).await?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    people::as_seen_by(member.role, assignee.iter_mut());
    Ok(Json(EvidenceRequestDefault {
        access: member,
        assignee,
    }))
}
