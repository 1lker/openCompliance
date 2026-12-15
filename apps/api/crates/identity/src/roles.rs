//! Workspace-local additions to internal members' built-in permissions.
use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use open_compliance_core::{
    capabilities::{Grant, MATRIX, PRESETS},
    people::PersonRef,
    validation,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use utoipa::ToSchema;

use crate::{
    AppError, AppState,
    access::{self, Member},
    errors::{database_unavailable as db, invalid, not_found},
    limits, route_guard,
};

#[derive(Serialize, ToSchema, sqlx::FromRow)]
struct CustomRole {
    id: String,
    name: String,
    #[sqlx(json)]
    grants: Vec<Grant>,
}

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
struct RoleHolder {
    person: PersonRef,
    role_id: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct WorkspaceRoles {
    access: Member,
    options: Vec<Grant>,
    roles: Vec<CustomRole>,
    members: Vec<RoleHolder>,
}

#[derive(Deserialize, ToSchema)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CustomRoleChange {
    Create { name: String, grants: Vec<Grant> },
    Delete { id: String },
    Assign { id: String, member: String },
    Remove { id: String, member: String },
}

async fn catalog(conn: &mut PgConnection, access: Member) -> Result<WorkspaceRoles, AppError> {
    let roles = sqlx::query_as::<_, CustomRole>(
        "SELECT id, name, grants FROM workspace_custom_roles WHERE workspace_id=$1
         ORDER BY lower(name)",
    )
    .bind(&access.workspace_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db)?;
    let members = sqlx::query_as::<_, (String, String, Option<String>)>(
        "SELECT m.member_id, COALESCE(p.display_name,p.contact_email,''), m.custom_role_id
         FROM workspace_members m
         LEFT JOIN workspace_member_profiles p USING(workspace_id,member_id)
         WHERE m.workspace_id=$1 AND m.role='operator' ORDER BY 2,1",
    )
    .bind(&access.workspace_id)
    .fetch_all(conn)
    .await
    .map_err(db)?
    .into_iter()
    .map(|(id, display_name, role_id)| RoleHolder {
        person: PersonRef {
            id,
            display_name,
            active: Some(true),
        },
        role_id,
    })
    .collect();
    let mut options = Vec::new();
    for &grant in MATRIX.iter().flat_map(|(_, grants)| grants.iter()) {
        if !options.contains(&grant) && access.may_delegate(&[grant]) {
            options.push(grant);
        }
    }
    Ok(WorkspaceRoles {
        access,
        options,
        roles,
        members,
    })
}

#[utoipa::path(get, path="/api/workspace/roles", operation_id="listWorkspaceRoles",
    responses((status=200, description="Custom roles, internal members and delegable permissions", body=WorkspaceRoles),
    (status=403, description="Workspace administration required")))]
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<WorkspaceRoles>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    Ok(Json(catalog(&mut tx, actor).await?))
}

fn role_name(input: &str) -> Result<String, AppError> {
    let name = validation::single_line_text(input, limits::TITLE_MAX).ok_or_else(invalid)?;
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

#[utoipa::path(post, path="/api/workspace/roles", operation_id="changeWorkspaceRoles",
    request_body=CustomRoleChange,
    responses((status=200,description="Updated roles and assignments",body=WorkspaceRoles),
    (status=400,description="Invalid or duplicate name, conflicting assignment or role still in use"),
    (status=403,description="Administration or requested permission missing"),
    (status=404,description="Unknown role or internal member")))]
pub async fn change(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CustomRoleChange>, JsonRejection>,
) -> Result<Json<WorkspaceRoles>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(input) = payload.map_err(|_| invalid())?;
    let ws = &actor.workspace_id;
    use CustomRoleChange::*;
    let (kind, target, role) = match input {
        Create { name, grants } => {
            let name = role_name(&name)?;
            check_grants(&actor, &grants)?;
            let role = sqlx::query_as::<_, CustomRole>(
                "INSERT INTO workspace_custom_roles(workspace_id,name,grants) VALUES($1,$2,$3)
                 ON CONFLICT DO NOTHING RETURNING id,name,grants",
            )
            .bind(ws)
            .bind(name)
            .bind(sqlx::types::Json(grants))
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(invalid)?;
            ("custom_role_created", &actor.member_id, role)
        }
        Delete { ref id } | Assign { ref id, .. } | Remove { ref id, .. } => {
            let role = sqlx::query_as::<_, CustomRole>(
                "SELECT id,name,grants FROM workspace_custom_roles WHERE workspace_id=$1 AND id=$2",
            )
            .bind(ws)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db)?
            .ok_or_else(not_found)?;
            if let Assign { ref member, .. } | Remove { ref member, .. } = input {
                let assign = matches!(input, Assign { .. });
                if assign {
                    check_grants(&actor, &role.grants)?;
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
                    return Err(invalid());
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
                check_grants(&actor, &role.grants)?;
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
                    return Err(invalid());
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
    let result = catalog(&mut tx, actor).await?;
    tx.commit().await.map_err(db)?;
    Ok(Json(result))
}
