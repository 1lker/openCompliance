//! Workspace-local additions to internal members' built-in permissions.
use axum::{
    Json,
    extract::{
        Query, State,
        rejection::{JsonRejection, QueryRejection},
    },
    http::HeaderMap,
};
use open_compliance_core::{
    capabilities::{Grant, MATRIX, PRESETS},
    people::{PersonRef, profile_display_name_sql},
    validation,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, AppState, ErrorCode,
    access::{self, Member},
    errors::{conflict, database_unavailable as db, invalid, not_found},
    members::{replay, routes::changeable, store, types::OperatorRequest},
    route_guard, valid_id,
};

#[derive(Serialize, ToSchema, sqlx::FromRow)]
pub(crate) struct CustomRole {
    id: String,
    name: String,
    #[sqlx(json)]
    grants: Vec<Grant>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct RoleHolder {
    #[sqlx(json)]
    person: PersonRef,
    role_id: Option<String>,
    #[sqlx(default)]
    read_only: bool,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRoles {
    next_after: Option<String>,
    assigned: Vec<String>,
    access: Member,
    options: Vec<Grant>,
    roles: Vec<CustomRole>,
    members: Vec<RoleHolder>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolePage {
    after: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoleRequest {
    workspace_id: String,
    member_id: String,
    request_id: String,
    change: CustomRoleChange,
}

#[derive(Deserialize, Serialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustomRoleChange {
    Create { name: String, grants: Vec<Grant> },
    Delete { id: String },
    Assign { id: String, member: String },
    Remove { id: String, member: String },
}

const MAX_ROLES: i64 = 50;
use open_compliance_core::limits::PAGE_SIZE;

async fn catalog(
    conn: &mut PgConnection,
    state: &AppState,
    access: Member,
    after: Option<String>,
) -> Result<WorkspaceRoles, AppError> {
    if after.as_deref().is_some_and(|id| !valid_id(id)) {
        return Err(invalid());
    }
    let roles = sqlx::query_as::<_, CustomRole>(
        "SELECT id, name, grants FROM workspace_custom_roles WHERE workspace_id=$1
         ORDER BY lower(name) LIMIT $2",
    )
    .bind(&access.workspace_id)
    .bind(MAX_ROLES)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let assigned = sqlx::query_scalar(
        "SELECT DISTINCT custom_role_id FROM workspace_members
         WHERE workspace_id=$1 AND custom_role_id IS NOT NULL ORDER BY custom_role_id LIMIT $2",
    )
    .bind(&access.workspace_id)
    .bind(MAX_ROLES)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let mut members = sqlx::query_as::<_, RoleHolder>(concat!(
        "SELECT jsonb_build_object('id', m.member_id, 'displayName', COALESCE(",
        profile_display_name_sql!("p"),
        ", ''), 'active', p.deactivated_at IS NULL) AS person, m.custom_role_id AS role_id
         FROM workspace_members m
         LEFT JOIN LATERAL (
            SELECT NULLIF(btrim(display_name), '') AS display_name, contact_email, deactivated_at
            FROM workspace_member_profiles WHERE workspace_id=m.workspace_id AND member_id=m.member_id
         ) p ON true
         WHERE m.workspace_id=$1 AND m.role='operator' AND ($2::text IS NULL OR m.member_id>$2)
         ORDER BY m.member_id LIMIT $3"
    ))
    .bind(&access.workspace_id)
    .bind(after)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let next_after = (members.len() > PAGE_SIZE).then(|| members[PAGE_SIZE - 1].person.id.clone());
    members.truncate(PAGE_SIZE);
    let shown: Vec<&str> = members
        .iter()
        .map(|holder| holder.person.id.as_str())
        .collect();
    let beyond = store::beyond_rights(conn, &access.workspace_id, &shown, &access)
        .await
        .map_err(db)?;
    for holder in &mut members {
        holder.read_only = beyond.contains(&holder.person.id)
            || changeable(&state.access, &access, &holder.person.id).is_err();
    }
    let mut options = Vec::new();
    for &grant in MATRIX.iter().flat_map(|(_, grants)| grants.iter()) {
        if !options.contains(&grant) && access.may_delegate(&[grant]) {
            options.push(grant);
        }
    }
    Ok(WorkspaceRoles {
        access,
        next_after,
        assigned,
        options,
        roles,
        members,
    })
}

#[utoipa::path(get, path="/api/workspace/roles", operation_id="listWorkspaceRoles",
    params(("after" = Option<String>, Query, description="Last operator ID on the preceding page")),
    responses((status=200, description="Custom roles, internal members and delegable permissions", body=WorkspaceRoles),
    (status=403, description="Workspace administration required")))]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    page: Result<Query<RolePage>, QueryRejection>,
) -> Result<Json<WorkspaceRoles>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    Ok(Json(
        catalog(&mut tx, &state, actor, page.map_err(|_| invalid())?.0.after).await?,
    ))
}

fn role_name(input: &str) -> Result<String, AppError> {
    // Leave space for every preset and the custom label in a 160-character review snapshot.
    let name = validation::single_line_text(input, 75).ok_or_else(invalid)?;
    let key: String = name
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    if key.is_empty()
        || ["operator", "reviewer", "participant", "tester"].contains(&key.as_str())
        || PRESETS
            .iter()
            .any(|p| format!("{p:?}").to_lowercase() == key)
    {
        return Err(invalid());
    }
    Ok(name)
}

fn check_grants(actor: &Member, grants: &[Grant]) -> Result<(), AppError> {
    if !actor.may_delegate(grants) {
        return Err(route_guard::wrong_role_error());
    }
    Ok(())
}

/// The custom role `id`, if it still exists, for a member who may give it.
pub(crate) async fn delegable(
    connection: &mut PgConnection,
    actor: &Member,
    id: &str,
) -> Result<Option<CustomRole>, AppError> {
    let role = sqlx::query_as::<_, CustomRole>(
        "SELECT id,name,grants FROM workspace_custom_roles WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&actor.workspace_id)
    .bind(id)
    .fetch_optional(connection)
    .await
    .map_err(db)?;
    if let Some(role) = &role {
        check_grants(actor, &role.grants)?;
    }
    Ok(role)
}

/// Records that a member holds a custom role again, as assigning it does.
pub(crate) async fn record_assigned(
    connection: &mut PgConnection,
    actor: &Member,
    member: &str,
    role: &CustomRole,
) -> Result<(), AppError> {
    sqlx::query(
        "INSERT INTO access_events(workspace_id,member_id,actor_member_id,kind,custom_role_change)
        VALUES($1,$2,$3,'custom_role_assigned',$4)",
    )
    .bind(&actor.workspace_id)
    .bind(member)
    .bind(&actor.member_id)
    .bind(sqlx::types::Json(role))
    .execute(connection)
    .await
    .map_err(db)?;
    Ok(())
}

#[utoipa::path(post, path="/api/workspace/roles", operation_id="changeWorkspaceRoles",
    request_body=RoleRequest,
    params(("after" = Option<String>, Query, description="Last operator ID on the preceding page")),
    responses((status=200,description="Updated roles and assignments",body=WorkspaceRoles),
    (status=400,description="Invalid role or request"),
    (status=403,description="Administration or requested permission missing"),
    (status=409,description="Request ID reused, duplicate or excessive roles, conflicting assignment, or a member with permissions the administrator lacks"),
    (status=404,description="Unknown role or internal member")))]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    page: Result<Query<RolePage>, QueryRejection>,
    payload: Result<Json<RoleRequest>, JsonRejection>,
) -> Result<Json<WorkspaceRoles>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(RoleRequest {
        workspace_id,
        member_id,
        request_id,
        change,
    }) = payload.map_err(|_| invalid())?;
    let request_id = OperatorRequest {
        workspace_id,
        member_id,
        request_id,
    }
    .check(&actor)?;
    let request = replay::Request::CustomRole { change: &change };
    if !replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        apply(&mut tx, &state, &actor, &change).await?;
        replay::record(&mut tx, &actor, &request_id, &request).await?;
    }
    let result = catalog(&mut tx, &state, actor, page.map_err(|_| invalid())?.0.after).await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(result))
}

async fn apply(
    tx: &mut PgConnection,
    state: &AppState,
    actor: &Member,
    input: &CustomRoleChange,
) -> Result<(), AppError> {
    let ws = &actor.workspace_id;
    use CustomRoleChange::*;
    let (kind, target, role) = match input {
        Create { name, grants } => {
            let name = role_name(name)?;
            check_grants(actor, grants)?;
            let role = sqlx::query_as::<_, CustomRole>(
                "INSERT INTO workspace_custom_roles(workspace_id,name,grants)
                 SELECT $1,$2,$3
                 WHERE (SELECT count(*) FROM workspace_custom_roles WHERE workspace_id=$1)<$4
                 ON CONFLICT DO NOTHING RETURNING id,name,grants",
            )
            .bind(ws)
            .bind(name)
            .bind(sqlx::types::Json(grants))
            .bind(MAX_ROLES)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(|| conflict(ErrorCode::Conflict))?;
            ("custom_role_created", &actor.member_id, role)
        }
        Delete { id } | Assign { id, .. } | Remove { id, .. } => {
            let role = sqlx::query_as::<_, CustomRole>(
                "SELECT id,name,grants FROM workspace_custom_roles WHERE workspace_id=$1 AND id=$2",
            )
            .bind(ws)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(not_found)?;
            if let Assign { member, .. } | Remove { member, .. } = input {
                changeable(&state.access, actor, member)?;
                store::keep_to_own_rights(tx, ws, member, actor).await?;
                let assign = matches!(input, Assign { .. });
                if assign {
                    check_grants(actor, &role.grants)?;
                }
                let previous = sqlx::query_scalar::<_, Option<String>>(
                    "SELECT custom_role_id FROM workspace_members
                     WHERE workspace_id=$1 AND member_id=$2 AND role='operator' FOR UPDATE",
                )
                .bind(ws)
                .bind(member)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db)?
                .ok_or_else(not_found)?;
                let expected = if assign { None } else { Some(id) };
                if previous.as_ref() != expected {
                    return Err(conflict(ErrorCode::Conflict));
                }
                sqlx::query(
                    "UPDATE workspace_members SET custom_role_id=$3
                     WHERE workspace_id=$1 AND member_id=$2",
                )
                .bind(ws)
                .bind(member)
                .bind(assign.then_some(id))
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                sqlx::query("DELETE FROM sessions WHERE workspace_id=$1 AND member_id=$2")
                    .bind(ws)
                    .bind(member)
                    .execute(&mut *tx)
                    .await
                    .map_err(db)?;
                store::end_outgrown_links(tx, ws, member)
                    .await
                    .map_err(db)?;
                store::end_links_made_by(tx, ws, member).await.map_err(db)?;
                (
                    if assign {
                        "custom_role_assigned"
                    } else {
                        "custom_role_removed"
                    },
                    member,
                    role,
                )
            } else {
                check_grants(actor, &role.grants)?;
                let deleted = sqlx::query(
                    "DELETE FROM workspace_custom_roles WHERE workspace_id=$1 AND id=$2
                    AND NOT EXISTS (SELECT 1 FROM workspace_members
                                    WHERE workspace_id=$1 AND custom_role_id=$2)",
                )
                .bind(ws)
                .bind(id)
                .execute(&mut *tx)
                .await
                .map_err(db)?;
                if deleted.rows_affected() == 0 {
                    return Err(conflict(ErrorCode::Conflict));
                }
                ("custom_role_deleted", &actor.member_id, role)
            }
        }
    };
    sqlx::query(
        "INSERT INTO access_events(workspace_id,member_id,actor_member_id,kind,custom_role_change)
        VALUES($1,$2,$3,$4,$5)",
    )
    .bind(ws)
    .bind(target)
    .bind(&actor.member_id)
    .bind(kind)
    .bind(sqlx::types::Json(role))
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    Ok(())
}
