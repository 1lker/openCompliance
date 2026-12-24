use super::*;
use crate::{
    members::{replay, types::OperatorRequest},
    people::{PersonRef, person_sql},
    validation,
};
use chrono::{DateTime, Utc};
use open_compliance_core::route_guard::MANAGE_SIGN_IN;
use serde::Serialize;
use utoipa::ToSchema;

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ScimGroup {
    id: String,
    display_name: String,
    #[schema(required = true)]
    preset: Option<Preset>,
}

#[derive(Serialize, ToSchema, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ScimEvent {
    action: String,
    at: DateTime<Utc>,
    #[schema(required = true)]
    token: Option<String>,
    #[sqlx(json)]
    actor: PersonRef,
    #[sqlx(json(nullable))]
    #[schema(required = true)]
    person: Option<PersonRef>,
    #[schema(required = true)]
    group_name: Option<String>,
    #[schema(required = true)]
    previous_presets: Option<Vec<Preset>>,
    #[schema(required = true)]
    presets: Option<Vec<Preset>>,
}

#[derive(Serialize, ToSchema)]
pub struct ScimSettings {
    access: access::Member,
    /// The presets the administrator who asks may give a group or take from it.
    #[serde(rename = "givablePresets")]
    givable_presets: Vec<Preset>,
    groups: Vec<ScimGroup>,
    events: Vec<ScimEvent>,
    tokens: Vec<admin::ApiTokenRow>,
    expiry: admin::ExpiryChoice,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScimMapping {
    workspace_id: String,
    member_id: String,
    request_id: String,
    group_id: String,
    /// Null clears this group's grant.
    #[schema(required = true)]
    preset: Option<Preset>,
}

#[utoipa::path(get,path="/api/workspace/scim",operation_id="scimSettings",
    responses((status=200,description="Provisioning tokens without secrets, mappings and recent changes",body=ScimSettings)))]
pub async fn settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
) -> Result<Json<ScimSettings>, AppError> {
    let (mut tx, actor) = access::guard(&state, &headers).await?;
    let result = catalog(&mut tx, actor, admin::settings(extension))
        .await
        .map_err(errors::database_unavailable)?;
    Ok(Json(result))
}

async fn catalog(
    db: &mut PgConnection,
    access: access::Member,
    settings: Settings,
) -> Result<ScimSettings, sqlx::Error> {
    let w = &access.workspace_id;
    let statement = admin::row_statement(
        "AND t.scopes = ARRAY['scim'] AND t.revoked_at IS NULL AND t.expires_at > statement_timestamp() ORDER BY t.id DESC",
    );
    let mut tokens: Vec<admin::ApiTokenRow> =
        sqlx::query_as::<_, admin::StoredRow>(sqlx::AssertSqlSafe(statement.as_str()))
            .bind(w)
            .fetch_all(&mut *db)
            .await?
            .into_iter()
            .map(Into::into)
            .collect();
    if MANAGE_SIGN_IN.admits(&access) {
        // They keep provisioning until somebody who may make one today replaces them.
        let replaceable: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT t.id::text FROM api_tokens t
             JOIN workspace_members creator
               ON (creator.workspace_id, creator.member_id) = (t.workspace_id, t.created_by_member_id)
             WHERE t.workspace_id = $1 AND t.scopes = ARRAY['scim'] AND t.revoked_at IS NULL
               AND NOT {}",
            MANAGE_SIGN_IN.member_sql("creator")
        )))
        .bind(w)
        .fetch_all(&mut *db)
        .await?;
        for token in &mut tokens {
            token.replace_advised = replaceable.contains(&token.id);
        }
    }
    let groups = sqlx::query_as(
        "SELECT id::text,display_name,preset FROM scim_groups
        WHERE workspace_id=$1 ORDER BY lower(display_name),id",
    )
    .bind(w)
    .fetch_all(&mut *db)
    .await?;
    let events = sqlx::query_as(concat!(
        "SELECT e.action, e.recorded_at AS at, t.name AS token, g.display_name AS group_name,
         e.previous_presets, e.presets, ",person_sql!("e.workspace_id","e.actor_member_id"),
        " AS actor, ", person_sql!("e.workspace_id","e.member_id")," AS person
         FROM scim_events e LEFT JOIN api_tokens t ON (e.workspace_id,e.token_id)=(t.workspace_id,t.id)
         LEFT JOIN scim_groups g ON (g.workspace_id,g.id)=(e.workspace_id,e.group_id)
         WHERE e.workspace_id=$1 ORDER BY e.id DESC LIMIT 20"))
        .bind(w).fetch_all(&mut *db).await?;
    let expiry = admin::expiry_choice(db, w, settings).await?.choice;
    Ok(ScimSettings {
        givable_presets: access.givable_presets(),
        access,
        tokens,
        expiry,
        groups,
        events,
    })
}

#[utoipa::path(put,path="/api/workspace/scim",operation_id="mapScimGroup",request_body=ScimMapping,
    responses((status=200,description="Updated provisioning settings",body=ScimSettings),
        (status=400,description="Invalid mapping or administrator preset"),
        (status=404,description="Unknown group"),(status=409,description="Request ID reused, or the old or new preset has permissions the administrator lacks")))]
pub async fn map_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    extension: Option<Extension<Settings>>,
    body: Result<Json<ScimMapping>, JsonRejection>,
) -> Result<Json<ScimSettings>, AppError> {
    let (mut tx, actor) = access::guard_locking_workspace(&state, &headers).await?;
    let Json(ScimMapping {
        workspace_id,
        member_id,
        request_id,
        group_id,
        preset,
    }) = body.map_err(|_| errors::invalid())?;
    let request_id = OperatorRequest {
        workspace_id,
        member_id,
        request_id,
    }
    .check(&actor)?;
    let group_id = validation::parse_positive_id(&group_id).ok_or_else(errors::not_found)?;
    if preset == Some(Preset::Administrator) {
        return Err(errors::invalid());
    }
    let request = replay::Request::ScimMapping { group_id, preset };
    if !replay::is_replay(&mut tx, &actor, &request_id, &request).await? {
        let w = &actor.workspace_id;
        let old: Option<Preset> = sqlx::query_scalar(
            "SELECT preset FROM scim_groups WHERE workspace_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(w)
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(errors::database_unavailable)?
        .ok_or_else(errors::not_found)?;
        if old != preset {
            // Both ways: the change takes the old preset from the group's members and gives the new.
            // Later syncs apply a mapping as it is, whoever set it.
            let givable = actor.givable_presets();
            if [old, preset]
                .iter()
                .flatten()
                .any(|preset| !givable.contains(preset))
            {
                return Err(MemberError::GivesMoreRights.into());
            }
            sqlx::query("UPDATE scim_groups SET preset=$3 WHERE workspace_id=$1 AND id=$2")
                .bind(w)
                .bind(group_id)
                .bind(preset)
                .execute(&mut *tx)
                .await
                .map_err(errors::database_unavailable)?;
            let source = Source {
                workspace: w,
                actor: &actor.member_id,
                token: None,
            };
            source
                .mapping(&mut tx, group_id, old, preset)
                .await
                .map_err(errors::database_unavailable)?;
            sqlx::query("INSERT INTO access_events(workspace_id,member_id,kind) VALUES ($1,$2,'scim_mapping_changed')")
                .bind(w).bind(&actor.member_id).execute(&mut *tx).await.map_err(errors::database_unavailable)?;
            let users:Vec<i64>=sqlx::query_scalar("SELECT user_id FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2 ORDER BY user_id")
                .bind(w).bind(group_id).fetch_all(&mut *tx).await.map_err(errors::database_unavailable)?;
            for user in users {
                directory::apply_roles(&mut tx, &source, user, Some(group_id)).await?;
            }
            prune(&mut tx, w)
                .await
                .map_err(errors::database_unavailable)?;
        }
        replay::record(&mut tx, &actor, &request_id, &request).await?;
    }
    let result = catalog(&mut tx, actor, admin::settings(extension))
        .await
        .map_err(errors::database_unavailable)?;
    tx.commit().await.map_err(errors::database_unavailable)?;
    Ok(Json(result))
}

pub(super) struct Source<'a> {
    pub workspace: &'a str,
    pub actor: &'a str,
    pub token: Option<i64>,
}

impl<'a> From<&'a ApiToken> for Source<'a> {
    fn from(t: &'a ApiToken) -> Self {
        Self {
            workspace: &t.workspace_id,
            actor: &t.actor_id,
            token: Some(t.id),
        }
    }
}

impl Source<'_> {
    pub(super) async fn mapping(
        &self,
        db: &mut PgConnection,
        id: i64,
        old: Option<Preset>,
        new: Option<Preset>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO scim_mapping_history(workspace_id,group_id,actor_member_id,token_id,previous_preset,preset)
            VALUES($1,$2,$3,$4,$5,$6)")
            .bind(self.workspace).bind(id).bind(self.actor).bind(self.token).bind(old).bind(new).execute(&mut *db).await?;
        let previous: Vec<_> = old.into_iter().collect();
        let next: Vec<_> = new.into_iter().collect();
        self.event(
            db,
            id,
            None,
            Some(id),
            "Group mapping changed",
            Some((&previous, &next)),
        )
        .await
    }

    pub(super) async fn event(
        &self,
        db: &mut PgConnection,
        id: i64,
        member: Option<&str>,
        group: Option<i64>,
        action: &str,
        delta: Option<(&[Preset], &[Preset])>,
    ) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO scim_events(workspace_id,actor_member_id,token_id,resource_id,member_id,group_id,action,previous_presets,presets)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
            .bind(self.workspace).bind(self.actor).bind(self.token).bind(id).bind(member).bind(group).bind(action)
            .bind(delta.map(|d|d.0)).bind(delta.map(|d|d.1)).execute(db).await?;
        Ok(())
    }
}

pub(super) async fn prune(db: &mut PgConnection, w: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM scim_events WHERE workspace_id=$1 AND id <=
        (SELECT id FROM scim_events WHERE workspace_id=$1 ORDER BY id DESC OFFSET 1000 LIMIT 1)",
    )
    .bind(w)
    .execute(db)
    .await?;
    Ok(())
}
