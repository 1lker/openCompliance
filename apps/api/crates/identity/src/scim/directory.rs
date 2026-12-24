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

/// Profile attributes a directory sends that the workspace keeps no field for, by how their lower-case
/// path starts: the enterprise extension (department, manager, employee number), addresses and phones.
const UNSTORED_PREFIXES: [&str; 3] = [
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:user",
    "addresses",
    "phonenumbers",
];

fn text(value: &Value, max: usize) -> Result<String, Failure> {
    validation::single_line_text(value.as_str().ok_or_else(invalid_value)?, max)
        .ok_or_else(invalid_value)
}
fn ids(value: &Value) -> Result<BTreeSet<i64>, Failure> {
    value
        .as_array()
        .ok_or_else(invalid_value)?
        .iter()
        .map(|v| {
            v["value"]
                .as_str()
                .and_then(validation::parse_positive_id)
                .ok_or_else(invalid_value)
        })
        .collect()
}

fn patch(kind: Kind, mut data: Value, body: Value) -> Result<Value, Failure> {
    let operations = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(invalid_value)?;
    for op in operations {
        let method = text(&op["op"], 16)?.to_ascii_lowercase();
        let remove = method == "remove";
        if !remove && method != "add" && method != "replace" {
            return Err(invalid_value());
        }
        let path = op.get("path").map(|v| text(v, 256)).transpose()?;
        let changes = if let Some(path) = path {
            json!({(path):op["value"]})
        } else {
            op["value"].clone()
        };
        for (key, val) in changes.as_object().ok_or_else(invalid_value)? {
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
                        .ok_or_else(invalid_value)?;
                    let id: String = serde_json::from_str(raw).map_err(|_| invalid_value())?;
                    if !remove {
                        return Err(invalid_value());
                    }
                    members.remove(&validation::parse_positive_id(&id).ok_or_else(invalid_value)?);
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
            // Profile attributes not represented in the workspace are accepted without
            // persisting arbitrary directory data. Formatted names feed displayName.
            if kind == Kind::Groups && lower == "id" {
                // Okta names the group it renames beside the new name. An ID never changes.
                if *val != data["id"] {
                    return Err(invalid_value());
                }
                continue;
            }
            if kind == Kind::Users {
                if UNSTORED_PREFIXES
                    .iter()
                    .any(|prefix| lower.starts_with(prefix))
                {
                    continue;
                }
                match lower.as_str() {
                    "name" if val.is_object() => {
                        if let Some(formatted) = val.get("formatted") {
                            data["displayName"] = formatted.clone();
                        }
                        continue;
                    }
                    "name.givenname"
                    | "name.familyname"
                    | "name.middlename"
                    | "name.honorificprefix"
                    | "name.honorificsuffix"
                    | "title"
                    | "nickname"
                    | "profileurl"
                    | "usertype"
                    | "locale"
                    | "timezone"
                    | "preferredlanguage" => continue,
                    _ => {}
                }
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
                _ => return Err(Failure(errors::invalid(), "invalidPath")),
            };
            if remove {
                if field != "externalId" && field != "displayName" {
                    return Err(invalid_value());
                }
                data.as_object_mut()
                    .ok_or_else(invalid_value)?
                    .remove(field);
            } else {
                if val.is_null() {
                    return Err(invalid_value());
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
        Action::Patch(v) => {
            // Only a patch that names it says whether the account is active.
            let mut unchanged = old.clone();
            if let Some(user) = unchanged.as_object_mut() {
                user.remove("active");
            }
            patch(kind, unchanged, v)?
        }
        Action::Delete => old.clone(),
        _ => return Err(invalid_value()),
    };
    let source = Source::from(token);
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
        let id = group(db, token, id, &key, external, data.get("members"), deleting).await?;
        source
            .event(db, id, None, Some(id), &format!("Group {verb}"), None)
            .await?;
        return Ok((id, verb));
    }
    let actor = &token.actor_id;
    let active = match data.get("active") {
        None => old["active"].as_bool().unwrap_or(true),
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("false") => false,
        Some(Value::String(s)) if s.eq_ignore_ascii_case("true") => true,
        _ => return Err(invalid_value()),
    } && !deleting;
    let previous = old["active"].as_bool().unwrap_or(false);
    let ends_account = deleting || data.get("active").is_some() && !active;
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
            .ok_or_else(invalid_value)?
    };
    let emails = data["emails"].take();
    let email = if emails.is_null() {
        key.clone()
    } else {
        let list = emails.as_array().ok_or_else(invalid_value)?;
        let item = list
            .iter()
            .find(|x| x["primary"] == true)
            .or_else(|| list.first())
            .ok_or_else(invalid_value)?;
        text(&item["value"], 254)?
    };
    let email = validation::valid_email(&email).ok_or_else(invalid_value)?;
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
        return Err(Failure(
            errors::forbidden(ErrorCode::RoleNotAllowed),
            "Cannot change token owner",
        ));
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
            return Err(Failure(errors::conflict(ErrorCode::Conflict), "uniqueness"));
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
            sqlx::query(
                "UPDATE scim_users SET applied_presets='{}' WHERE workspace_id=$1 AND id=$2",
            )
            .bind(w)
            .bind(id)
            .execute(&mut *db)
            .await?;
            apply_roles(db, &source, id, None).await?;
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
    } else if ends_account {
        reopening::directory_ended(db, w, &member).await?;
    }
    let id = if deleting {
        sqlx::query_scalar(
            "DELETE FROM scim_users WHERE workspace_id=$1 AND member_id=$2 RETURNING id",
        )
        .bind(w)
        .bind(&member)
        .fetch_one(&mut *db)
        .await?
    } else {
        sqlx::query_scalar("INSERT INTO scim_users(workspace_id,member_id,user_name,external_id) VALUES ($1,$2,$3,$4)
            ON CONFLICT (workspace_id,member_id) DO UPDATE SET user_name=$3,external_id=$4 RETURNING id")
            .bind(w).bind(&member).bind(key).bind(external).fetch_one(&mut *db).await?
    };
    if !deleting
        && old["emails"][0]["value"]
            .as_str()
            .is_some_and(|before| before != email)
    {
        api_tokens::event(db, token, "scim_contact_changed").await?;
        source
            .event(db, id, Some(&member), None, "Contact email changed", None)
            .await?;
    }
    source
        .event(db, id, Some(&member), None, &format!("User {verb}"), None)
        .await?;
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
    let source = Source::from(token);
    let mapped: Option<Preset> =
        sqlx::query_scalar("SELECT preset FROM scim_groups WHERE workspace_id=$1 AND id=$2")
            .bind(w)
            .bind(id)
            .fetch_one(&mut *db)
            .await?;
    let previous: BTreeSet<i64> = sqlx::query_scalar(
        "SELECT user_id FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2",
    )
    .bind(w)
    .bind(id)
    .fetch_all(&mut *db)
    .await?
    .into_iter()
    .collect();
    let desired = if deleting {
        BTreeSet::new()
    } else {
        members.map(ids).transpose()?.unwrap_or_default()
    };
    let removed: Vec<_> = previous.difference(&desired).copied().collect();
    let added: Vec<_> = desired.difference(&previous).copied().collect();
    if !added.is_empty() {
        let inserted = sqlx::query(
            "INSERT INTO scim_memberships(workspace_id,group_id,user_id)
            SELECT workspace_id,$2,id FROM scim_users WHERE workspace_id=$1 AND id=ANY($3)",
        )
        .bind(w)
        .bind(id)
        .bind(&added)
        .execute(&mut *db)
        .await?;
        if inserted.rows_affected() != added.len() as u64 {
            return Err(invalid_value());
        }
    }
    if deleting {
        if mapped.is_some() {
            source.mapping(db, id, mapped, None).await?;
        }
        sqlx::query("DELETE FROM scim_groups WHERE workspace_id=$1 AND id=$2")
            .bind(w)
            .bind(id)
            .execute(&mut *db)
            .await?;
    } else if !removed.is_empty() {
        sqlx::query("DELETE FROM scim_memberships WHERE workspace_id=$1 AND group_id=$2 AND user_id=ANY($3)")
            .bind(w).bind(id).bind(&removed).execute(&mut *db).await?;
    }
    if mapped.is_some() {
        for user in added.into_iter().chain(removed) {
            apply_roles(db, &source, user, Some(id)).await?;
        }
    }
    Ok(id)
}

/// Only replace a grant still owned by provisioning. A local role, custom assignment,
/// or change to the last applied presets takes precedence over later syncs.
pub(super) async fn apply_roles(
    db: &mut PgConnection,
    source: &Source<'_>,
    user: i64,
    group: Option<i64>,
) -> Result<(), MemberError> {
    let w = source.workspace;
    let Some((member,previous))=sqlx::query_as::<_,(String,Vec<Preset>)>(
        "SELECT u.member_id,u.applied_presets FROM scim_users u
         JOIN workspace_members m USING(workspace_id,member_id)
         WHERE u.workspace_id=$1 AND u.id=$2 AND m.custom_role_id IS NULL
           AND ((m.role='participant' AND cardinality(u.applied_presets)=0)
             OR (m.role='operator' AND cardinality(u.applied_presets)>0 AND m.presets=u.applied_presets))
         FOR UPDATE OF m")
        .bind(w).bind(user).fetch_optional(&mut *db).await? else{return Ok(());};
    let mut presets: Vec<Preset> = sqlx::query_scalar(
        "SELECT DISTINCT g.preset FROM scim_memberships m JOIN scim_groups g
         ON (g.workspace_id,g.id)=(m.workspace_id,m.group_id)
         WHERE m.workspace_id=$1 AND m.user_id=$2 AND g.preset IS NOT NULL",
    )
    .bind(w)
    .bind(user)
    .fetch_all(&mut *db)
    .await?;
    presets.sort();
    if presets == previous {
        return Ok(());
    }
    let role = if presets.is_empty() {
        Role::Participant
    } else {
        Role::Operator
    };
    store::change_role(db, w, &member, role, &presets, source.actor).await?;
    sqlx::query("UPDATE scim_users SET applied_presets=$3 WHERE workspace_id=$1 AND id=$2")
        .bind(w)
        .bind(user)
        .bind(&presets)
        .execute(&mut *db)
        .await?;
    source
        .event(
            db,
            user,
            Some(&member),
            group,
            "Member access changed",
            Some((&previous, &presets)),
        )
        .await?;
    Ok(())
}
