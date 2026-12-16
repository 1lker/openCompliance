use super::*;
use crate::{
    access::Role,
    capabilities::Preset,
    members::{
        store,
        types::{NewMember, SignInSetup},
    },
    validation,
};
use std::collections::BTreeSet;

fn text(value: &Value, max: usize) -> Result<String, Failure> {
    validation::single_line_text(value.as_str().ok_or_else(invalid)?, max).ok_or_else(invalid)
}
fn ids(value: &Value) -> Result<BTreeSet<i64>, Failure> {
    value
        .as_array()
        .ok_or_else(invalid)?
        .iter()
        .map(|v| {
            v["value"]
                .as_str()
                .and_then(validation::parse_positive_id)
                .ok_or_else(invalid)
        })
        .collect()
}

fn patch(kind: Kind, mut data: Value, body: Value) -> Result<Value, Failure> {
    let operations = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(invalid)?;
    for op in operations {
        let method = text(&op["op"], 16)?.to_ascii_lowercase();
        let remove = method == "remove";
        if !remove && method != "add" && method != "replace" {
            return Err(invalid());
        }
        let path = op.get("path").map(|v| text(v, 256)).transpose()?;
        let changes = if let Some(path) = path {
            json!({(path):op["value"]})
        } else {
            op["value"].clone()
        };
        for (key, val) in changes.as_object().ok_or_else(invalid)? {
            let key = key
                .strip_prefix(&format!("{}:", kind.schema()))
                .unwrap_or(key);
            let lower = key.to_ascii_lowercase();
            if kind == Kind::Groups && (lower == "members" || lower.starts_with("members[")) {
                let mut members = ids(&data["members"])?;
                if let Some(filter) = lower.strip_prefix("members[") {
                    let raw = filter
                        .strip_suffix(']')
                        .and_then(|s| s.trim().strip_prefix("value eq "))
                        .ok_or_else(invalid)?;
                    let id: String = serde_json::from_str(raw).map_err(|_| invalid())?;
                    if !remove {
                        return Err(invalid());
                    }
                    members.remove(&validation::parse_positive_id(&id).ok_or_else(invalid)?);
                } else if remove && val.is_null() {
                    members.clear();
                } else {
                    let incoming = ids(val)?;
                    match method.as_str() {
                        "add" => members.extend(incoming),
                        "remove" => members.retain(|id| !incoming.contains(id)),
                        _ => members = incoming,
                    }
                }
                data["members"] = Value::Array(
                    members
                        .into_iter()
                        .map(|id| json!({"value":id.to_string()}))
                        .collect(),
                );
                continue;
            }
            let field = match lower.as_str() {
                "externalid" => "externalId",
                "displayname" => "displayName",
                "username" if kind == Kind::Users => "userName",
                "active" if kind == Kind::Users => "active",
                "emails" if kind == Kind::Users => "emails",
                "name.formatted" if kind == Kind::Users => "displayName",
                "emails[type eq \"work\"].value" if kind == Kind::Users && !remove => {
                    data["emails"] = json!([{"value":val}]);
                    continue;
                }
                _ => return Err(Failure(StatusCode::BAD_REQUEST, "invalidPath")),
            };
            if remove {
                if field != "externalId" && field != "displayName" {
                    return Err(invalid());
                }
                data.as_object_mut().ok_or_else(invalid)?.remove(field);
            } else {
                if val.is_null() {
                    return Err(invalid());
                }
                data[field] = val.clone();
            }
        }
    }
    Ok(data)
}

pub(super) async fn write(
    db: &mut PgConnection,
    token: &ApiToken,
    kind: Kind,
    id: Option<i64>,
    action: Action,
) -> Result<(i64, &'static str), Failure> {
    let w = &token.workspace_id;
    let old = if id.is_some() {
        read(
            db,
            w,
            kind,
            id,
            Page {
                filter: None,
                start_index: None,
                count: None,
            },
        )
        .await?
    } else {
        Value::Null
    };
    let deleting = matches!(action, Action::Delete);
    let mut data = match action {
        Action::Create(v) | Action::Replace(v) => v,
        Action::Patch(v) => patch(kind, old.clone(), v)?,
        Action::Delete => old.clone(),
        _ => return Err(invalid()),
    };
    let external = data.get("externalId").map(|v| text(v, 256)).transpose()?;
    let key = text(
        &data[kind.key()],
        if kind == Kind::Users { 254 } else { 160 },
    )?;
    let mut verb = if id.is_none() {
        "created"
    } else if deleting {
        "deleted"
    } else {
        "updated"
    };
    if kind == Kind::Groups {
        return Ok((
            group(db, token, id, &key, external, data.get("members"), deleting).await?,
            verb,
        ));
    }
    let actor = &token.created_by_member_id;
    let active = match data.get("active") {
        None => old["active"].as_bool().unwrap_or(true),
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
        _ => return Err(invalid()),
    } && !deleting;
    let previous = old["active"].as_bool().unwrap_or(false);
    let name = if let Some(v) = data
        .get("displayName")
        .or_else(|| data.pointer("/name/formatted"))
    {
        text(v, 160)?
    } else {
        let full = format!(
            "{} {}",
            data["name"]["givenName"].as_str().unwrap_or(""),
            data["name"]["familyName"].as_str().unwrap_or("")
        );
        validation::single_line_text(if full.trim().is_empty() { &key } else { &full }, 160)
            .ok_or_else(invalid)?
    };
    let emails = data["emails"].take();
    let email = if emails.is_null() {
        key.clone()
    } else {
        let list = emails.as_array().ok_or_else(invalid)?;
        let item = list
            .iter()
            .find(|x| x["primary"] == true)
            .or_else(|| list.first())
            .ok_or_else(invalid)?;
        text(&item["value"], 254)?
    };
    let email = validation::valid_email(&email).ok_or_else(invalid)?;
    let member = if let Some(id) = id {
        sqlx::query_scalar::<_, String>(
            "SELECT member_id FROM scim_users WHERE workspace_id=$1 AND id=$2",
        )
        .bind(w)
        .bind(id)
        .fetch_one(&mut *db)
        .await?
    } else {
        store::allocate_member_id(db, w, Some(&email), &name).await?
    };
    if member == *actor {
        return Err(Failure(StatusCode::FORBIDDEN, "Cannot change token owner"));
    }
    if active {
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM workspace_members
                JOIN workspace_member_profiles USING (workspace_id, member_id)
                WHERE workspace_id = $1 AND member_id <> $2
                  AND lower(contact_email) = lower($3)
             )",
        )
        .bind(w)
        .bind(&member)
        .bind(&email)
        .fetch_one(&mut *db)
        .await?;
        if taken {
            return Err(Failure(StatusCode::CONFLICT, "uniqueness"));
        }
    }
    if !previous && (active || id.is_none()) {
        let input = NewMember {
            workspace_id: w.clone(),
            member_id: member.clone(),
            contact_email: Some(email.clone()),
            display_name: name.clone(),
            role: Role::Participant,
            presets: vec![],
        };
        store::add(db, &input, actor, SignInSetup::Provisioned).await?;
        if let Some(id) = id {
            apply_roles(db, token, id).await?;
            verb = "reactivated";
        }
    } else if !deleting {
        sqlx::query("UPDATE workspace_member_profiles SET display_name=$3,contact_email=$4 WHERE workspace_id=$1 AND member_id=$2")
            .bind(w).bind(&member).bind(&name).bind(&email).execute(&mut *db).await?;
    }
    if active {
        sqlx::query("INSERT INTO policy_directory_people(workspace_id,member_id,display_name,email) VALUES ($1,$2,$3,$4)
        ON CONFLICT (workspace_id,member_id) WHERE member_id IS NOT NULL DO UPDATE SET display_name=$3,email=$4,updated_at=statement_timestamp()")
        .bind(w).bind(&member).bind(&name).bind(&email).execute(&mut *db).await?;
    } else if previous || id.is_none() {
        // The profile trigger opens a departure and closes outstanding policy grants.
        store::deactivate(db, w, &member, actor).await?;
        if !deleting {
            verb = "deactivated";
        }
    }
    let id = if deleting {
        sqlx::query_scalar(
            "DELETE FROM scim_users WHERE workspace_id=$1 AND member_id=$2 RETURNING id",
        )
        .bind(w)
        .bind(member)
        .fetch_one(db)
        .await?
    } else {
        sqlx::query_scalar("INSERT INTO scim_users(workspace_id,member_id,user_name,external_id) VALUES ($1,$2,$3,$4)
            ON CONFLICT (workspace_id,member_id) DO UPDATE SET user_name=$3,external_id=$4 RETURNING id")
            .bind(w).bind(member).bind(key).bind(external).fetch_one(db).await?
    };
    Ok((id, verb))
}

async fn group(
    db: &mut PgConnection,
    token: &ApiToken,
    id: Option<i64>,
    name: &str,
    external: Option<String>,
    members: Option<&Value>,
    deleting: bool,
) -> Result<i64, Failure> {
    let w = &token.workspace_id;
    let id = if let Some(id) = id {
        sqlx::query(
            "UPDATE scim_groups SET display_name=$3,external_id=$4 WHERE workspace_id=$1 AND id=$2",
        )
        .bind(w)
        .bind(id)
        .bind(name)
        .bind(external)
        .execute(&mut *db)
        .await?;
        id
    } else {
        sqlx::query_scalar("INSERT INTO scim_groups(workspace_id,display_name,external_id) VALUES ($1,$2,$3) RETURNING id")
            .bind(w).bind(name).bind(external).fetch_one(&mut *db).await?
    };
    let mut affected: BTreeSet<i64> = sqlx::query_scalar(
        "DELETE FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2 RETURNING user_id",
    )
    .bind(w)
    .bind(id)
    .fetch_all(&mut *db)
    .await?
    .into_iter()
    .collect();
    if deleting {
        sqlx::query("DELETE FROM scim_groups WHERE workspace_id=$1 AND id=$2")
            .bind(w)
            .bind(id)
            .execute(&mut *db)
            .await?;
    } else if let Some(members) = members {
        let users: Vec<_> = ids(members)?.into_iter().collect();
        let inserted = sqlx::query(
            "INSERT INTO scim_memberships(workspace_id,group_id,user_id)
            SELECT workspace_id,$2,id FROM scim_users WHERE workspace_id=$1 AND id=ANY($3)",
        )
        .bind(w)
        .bind(id)
        .bind(&users)
        .execute(&mut *db)
        .await?;
        if inserted.rows_affected() != users.len() as u64 {
            return Err(invalid());
        }
        affected.extend(users);
    }
    for user in affected {
        apply_roles(db, token, user).await?;
    }
    Ok(id)
}

async fn apply_roles(db: &mut PgConnection, token: &ApiToken, user: i64) -> Result<(), Failure> {
    let w = &token.workspace_id;
    let Some(member) = sqlx::query_scalar::<_, String>(
        "SELECT u.member_id FROM scim_users u JOIN workspace_members USING(workspace_id,member_id)
        WHERE u.workspace_id=$1 AND u.id=$2",
    )
    .bind(w)
    .bind(user)
    .fetch_optional(&mut *db)
    .await?
    else {
        return Ok(());
    };
    if member == token.created_by_member_id {
        return Err(Failure(StatusCode::FORBIDDEN, "Cannot change token owner"));
    }
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT lower(g.display_name) FROM scim_memberships m JOIN scim_groups g
        ON (g.workspace_id,g.id)=(m.workspace_id,m.group_id) WHERE m.workspace_id=$1 AND m.user_id=$2",
    )
    .bind(w)
    .bind(user)
    .fetch_all(&mut *db)
    .await?;
    let mut presets: Vec<_> = names
        .iter()
        .filter_map(|name| match name.as_str() {
            "compliance manager" => Some(Preset::ComplianceManager),
            "control owner" => Some(Preset::ControlOwner),
            "contributor" => Some(Preset::Contributor),
            "approver" => Some(Preset::Approver),
            _ => None,
        })
        .collect();
    presets.sort();
    let role = if presets.is_empty() {
        Role::Participant
    } else {
        Role::Operator
    };
    match store::change_role(db, w, &member, role, &presets, &token.created_by_member_id).await {
        Ok(()) | Err(MemberError::RoleUnchanged) => Ok(()),
        Err(e) => Err(e.into()),
    }
}
